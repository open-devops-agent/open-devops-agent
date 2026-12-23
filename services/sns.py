"""
Verify Amazon SNS messages and confirm topic subscriptions (POST /webhook/cloudwatch).

SNS signs each HTTPS delivery with a certificate that the message only names by URL,
so the URL has to be the SNS endpoint of the topic's own region: anywhere else, a
forger could host a certificate of their own. The same endpoint is used to confirm a
subscription; the ``SubscribeURL`` in the message is never requested.
"""
from __future__ import annotations

import base64
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

CLOCK_SKEW = timedelta(minutes=5)
# SNS retries a delivery for at most an hour, so nothing genuine is older than that.
MAX_MESSAGE_AGE = timedelta(hours=1) + CLOCK_SKEW
MAX_CERTIFICATE_BYTES = 64 * 1024
MAX_CACHED_CERTIFICATES = 10

_CONFIRMATION_FIELDS = (
    "Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type",
)
# The signed fields of each message type, in the order AWS signs them.
_SIGNED_FIELDS = {
    "Notification": ("Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"),
    "SubscriptionConfirmation": _CONFIRMATION_FIELDS,
    "UnsubscribeConfirmation": _CONFIRMATION_FIELDS,
}
_DNS_SUFFIXES = {
    "aws": "amazonaws.com",
    "aws-us-gov": "amazonaws.com",
    "aws-cn": "amazonaws.com.cn",
    "aws-eusc": "amazonaws.eu",
}
# A looser region would also accept sns.s3-us-west-2.amazonaws.com: an S3 bucket named "sns".
_TOPIC_ARN = re.compile(
    r"arn:(aws|aws-cn|aws-us-gov|aws-eusc):sns:([a-z]+(?:-[a-z]+)+-[0-9]+):[0-9]{12}:[A-Za-z0-9_-]+"
)

_certificates: Dict[str, x509.Certificate] = {}


class SnsMessageError(Exception):
    """The message is not a genuine, recent SNS message."""


class SnsUnavailableError(Exception):
    """SNS did not answer as needed, so its delivery should be retried."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def is_sns_message(payload: Dict[str, Any]) -> bool:
    """Whether the payload has the SNS envelope at all (raw message delivery drops it)."""
    kind = payload.get("Type")
    return isinstance(kind, str) and kind in _SIGNED_FIELDS


def _string_to_sign(message: Dict[str, Any]) -> bytes:
    if not is_sns_message(message):
        raise SnsMessageError("unknown Type")
    lines = []
    for name in _SIGNED_FIELDS[message["Type"]]:
        if name == "Subject" and name not in message:
            continue
        value = message.get(name)
        if not isinstance(value, str):
            raise SnsMessageError(f"{name} is not a string")
        # A line break would let one field pose as the next; only Message, the first, may have one.
        if name != "Message" and ("\n" in value or "\r" in value):
            raise SnsMessageError(f"{name} contains a line break")
        lines += (name, value)
    try:
        return "".join(f"{line}\n" for line in lines).encode("utf-8")
    except UnicodeEncodeError:
        raise SnsMessageError("a signed field is not valid UTF-8") from None


def _sns_host(topic_arn: str) -> str:
    match = _TOPIC_ARN.fullmatch(topic_arn)
    if not match:
        raise SnsMessageError("TopicArn is not an SNS topic ARN")
    partition, region = match.groups()
    return f"sns.{region}.{_DNS_SUFFIXES[partition]}"


def _check_timestamp(value: str) -> None:
    try:
        age = _utcnow() - datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):  # TypeError: it has no time zone
        raise SnsMessageError("Timestamp is not a UTC time") from None
    if not -CLOCK_SKEW <= age <= MAX_MESSAGE_AGE:
        raise SnsMessageError("Timestamp is too old or in the future")


async def _signing_certificate(url: str) -> x509.Certificate:
    if url in _certificates:
        return _certificates[url]
    pem = b""
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
            async with client.stream("GET", url) as response:
                if response.status_code != 200:
                    raise SnsUnavailableError(f"certificate answered {response.status_code}")
                async for chunk in response.aiter_bytes():
                    pem += chunk
                    if len(pem) > MAX_CERTIFICATE_BYTES:
                        raise SnsUnavailableError("certificate response is too large")
        certificate = x509.load_pem_x509_certificate(pem)
    except (httpx.HTTPError, ValueError) as exc:
        raise SnsUnavailableError(f"certificate request failed: {type(exc).__name__}") from None
    if len(_certificates) >= MAX_CACHED_CERTIFICATES:
        _certificates.pop(next(iter(_certificates)))
    _certificates[url] = certificate
    return certificate


async def verify_message(message: Dict[str, Any]) -> None:
    """
    Check that SNS sent this message, for its own topic, within the last hour.

    Raises:
        SnsMessageError: The message is not genuine; a retry would not help
        SnsUnavailableError: The signing certificate could not be fetched
    """
    signed = _string_to_sign(message)
    host = _sns_host(message["TopicArn"])
    url = message.get("SigningCertURL")
    certificate_url = rf"https://{re.escape(host)}/SimpleNotificationService-[0-9a-fA-F]+\.pem"
    if not isinstance(url, str) or not re.fullmatch(certificate_url, url):
        raise SnsMessageError("SigningCertURL is not a certificate of the topic's SNS endpoint")
    version = message.get("SignatureVersion")
    if version == "1":
        digest: hashes.HashAlgorithm = hashes.SHA1()  # nosec B303 - SNS's default signature hash
    elif version == "2":
        digest = hashes.SHA256()
    else:
        raise SnsMessageError("SignatureVersion is not supported")
    try:
        signature = base64.b64decode(message.get("Signature"), validate=True)
    except (TypeError, ValueError):
        raise SnsMessageError("Signature is not base64") from None
    _check_timestamp(message["Timestamp"])

    certificate = await _signing_certificate(url)
    if not certificate.not_valid_before_utc <= _utcnow() <= certificate.not_valid_after_utc:
        raise SnsMessageError("the signing certificate is not currently valid")
    key = certificate.public_key()
    if not isinstance(key, rsa.RSAPublicKey):
        raise SnsMessageError("the signing certificate has no RSA key")
    try:
        key.verify(signature, signed, padding.PKCS1v15(), digest)
    except InvalidSignature:
        raise SnsMessageError("the signature does not match") from None


async def confirm_subscription(message: Dict[str, Any]) -> None:
    """
    Confirm the subscription of a verified ``SubscriptionConfirmation`` message.

    Raises:
        SnsUnavailableError: SNS did not confirm it
    """
    params = {
        "Action": "ConfirmSubscription",
        "TopicArn": message["TopicArn"],
        "Token": message["Token"],
        "Version": "2010-03-31",
    }
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
            response = await client.get(f"https://{_sns_host(message['TopicArn'])}/", params=params)
    except httpx.HTTPError as exc:
        raise SnsUnavailableError(f"confirmation request failed: {type(exc).__name__}") from None
    if response.status_code != 200:
        raise SnsUnavailableError(f"confirmation request answered {response.status_code}")
