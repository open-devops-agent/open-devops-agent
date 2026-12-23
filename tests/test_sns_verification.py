"""SNS message verification and subscription confirmation for /webhook/cloudwatch."""
import base64
import functools
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from services import sns
from services.sns import SnsMessageError, SnsUnavailableError

HOST = "sns.us-west-2.amazonaws.com"
TOPIC_ARN = "arn:aws:sns:us-west-2:123456789012:MyTopic"
CERT_URL = f"https://{HOST}/SimpleNotificationService-f3ecfb7224c7233fe7bb5f59f96de52f.pem"
CONFIRM_URL = f"https://{HOST}/"


@functools.lru_cache(maxsize=None)
def private_key(kind):
    if kind == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def certificate(kind="rsa", starts=timedelta(days=-1), ends=timedelta(days=300)):
    """A self-signed certificate for the test key, as PEM."""
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sns.amazonaws.com")])
    key = private_key(kind)
    built = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now + starts)
        .not_valid_after(now + ends)
        .sign(key, hashes.SHA256())
    )
    return built.public_bytes(serialization.Encoding.PEM)


def timestamp(offset=timedelta(0)):
    sent = datetime.now(timezone.utc) + offset
    return sent.strftime("%Y-%m-%dT%H:%M:%S.") + f"{sent.microsecond // 1000:03d}Z"


def notification(**fields):
    message = {
        "Type": "Notification",
        "MessageId": "22b80b92-fdea-4c2c-8f9d-bdfb0c7bf324",
        "TopicArn": TOPIC_ARN,
        "Subject": "My First Message",
        "Message": "Hello world!",
        "Timestamp": timestamp(),
        "SignatureVersion": "1",
        "SigningCertURL": CERT_URL,
        "UnsubscribeURL": f"https://{HOST}/?Action=Unsubscribe&SubscriptionArn={TOPIC_ARN}:c9135db0",
        **fields,
    }
    return {name: value for name, value in message.items() if value is not None}


def confirmation(kind="SubscriptionConfirmation", **fields):
    return {
        "Type": kind,
        "MessageId": "165545c9-2a5c-472c-8df2-7ff2be2b3b1b",
        "Token": "2336412f37",
        "TopicArn": TOPIC_ARN,
        "Message": "You have chosen to subscribe to the topic.\nTo confirm, visit the SubscribeURL.",
        "SubscribeURL": f"https://{HOST}/?Action=ConfirmSubscription&TopicArn={TOPIC_ARN}&Token=2336412f37",
        "Timestamp": timestamp(),
        "SignatureVersion": "1",
        "SigningCertURL": CERT_URL,
        **fields,
    }


def string_to_sign(m):
    """The string AWS documents, written out here so it does not depend on the code under test."""
    if m["Type"] == "Notification":
        subject = f"Subject\n{m['Subject']}\n" if "Subject" in m else ""
        return (
            f"Message\n{m['Message']}\nMessageId\n{m['MessageId']}\n{subject}"
            f"Timestamp\n{m['Timestamp']}\nTopicArn\n{m['TopicArn']}\nType\nNotification\n"
        )
    return (
        f"Message\n{m['Message']}\nMessageId\n{m['MessageId']}\nSubscribeURL\n{m['SubscribeURL']}\n"
        f"Timestamp\n{m['Timestamp']}\nToken\n{m['Token']}\nTopicArn\n{m['TopicArn']}\nType\n{m['Type']}\n"
    )


def sign(message):
    digest = hashes.SHA1()  # nosec B303 - SNS's default signature hash
    if message["SignatureVersion"] == "2":
        digest = hashes.SHA256()
    signature = private_key("rsa").sign(string_to_sign(message).encode(), padding.PKCS1v15(), digest)
    return {**message, "Signature": base64.b64encode(signature).decode()}


@pytest.fixture
def aws(monkeypatch):
    """Record every outgoing request. ``pem`` answers certificate requests, ``confirm`` the rest."""
    fake = SimpleNamespace(
        requests=[],
        pem=lambda request: httpx.Response(200, content=certificate()),
        confirm=lambda request: httpx.Response(200, text="<ConfirmSubscriptionResponse/>"),
    )

    def receive(request):
        fake.requests.append(request)
        return (fake.pem if request.url.path.endswith(".pem") else fake.confirm)(request)

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        "httpx.AsyncClient",
        lambda **kwargs: client_type(transport=httpx.MockTransport(receive), **kwargs),
    )
    monkeypatch.setattr(sns, "_certificates", {})
    fake.urls = lambda: [str(request.url) for request in fake.requests]
    return fake


@pytest.mark.asyncio
@pytest.mark.parametrize("version", ["1", "2"])
@pytest.mark.parametrize(
    "message",
    [
        notification,
        functools.partial(notification, Subject=None),
        functools.partial(notification, Message="two\nlines\r\nhéllo"),
        confirmation,
        functools.partial(confirmation, "UnsubscribeConfirmation"),
    ],
    ids=["subject", "no-subject", "multiline", "subscribe", "unsubscribe"],
)
async def test_a_signed_message_is_accepted(aws, message, version):
    await sns.verify_message(sign(message(SignatureVersion=version)))
    assert aws.urls() == [CERT_URL]
    limits = aws.requests[0].extensions["timeout"]
    assert all(limit and limit <= 5 for limit in limits.values()), limits


TAMPERED = [
    (notification, {"Message": "Goodbye world!"}),
    (notification, {"MessageId": "00000000-fdea-4c2c-8f9d-bdfb0c7bf324"}),
    (notification, {"Subject": "Another subject"}),
    (notification, {"Subject": None}),
    (functools.partial(notification, Subject=None), {"Subject": "Added"}),
    (notification, {"Timestamp": timestamp(timedelta(seconds=-30))}),
    (notification, {"TopicArn": "arn:aws:sns:us-west-2:210987654321:MyTopic"}),
    (confirmation, {"Message": "Changed"}),
    (confirmation, {"MessageId": "00000000-2a5c-472c-8df2-7ff2be2b3b1b"}),
    (confirmation, {"SubscribeURL": "https://example.net/"}),
    (confirmation, {"Timestamp": timestamp(timedelta(seconds=-30))}),
    (confirmation, {"Token": "0000000000"}),
    (confirmation, {"TopicArn": "arn:aws:sns:us-west-2:210987654321:MyTopic"}),
    (confirmation, {"Type": "UnsubscribeConfirmation"}),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("message, change", TAMPERED)
async def test_a_changed_field_is_refused(aws, message, change):
    changed = {**sign(message()), **change}
    with pytest.raises(SnsMessageError, match="signature does not match"):
        await sns.verify_message({k: v for k, v in changed.items() if v is not None})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        CERT_URL.replace("https:", "http:"),
        "https://example.net/SimpleNotificationService-f3ecfb72.pem",
        "https://sns.s3-us-west-2.amazonaws.com/SimpleNotificationService-f3ecfb72.pem",
        "https://sns.us-west-2.amazonaws.com.example.net/SimpleNotificationService-f3ecfb72.pem",
        "https://snsxus-west-2.amazonaws.com/SimpleNotificationService-f3ecfb72.pem",
        f"https://user:pass@{HOST}/SimpleNotificationService-f3ecfb72.pem",
        f"https://{HOST}@example.net/SimpleNotificationService-f3ecfb72.pem",
        f"https://{HOST}:8443/SimpleNotificationService-f3ecfb72.pem",
        CERT_URL + "?x=1",
        CERT_URL + "#x",
        CERT_URL + "\n",
        f"https://{HOST}/other.pem",
        f"https://{HOST}/a/../SimpleNotificationService-f3ecfb72.pem",
        "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-f3ecfb72.pem",
        "https://sns.us-west-2.amazonaws.com.cn/SimpleNotificationService-f3ecfb72.pem",
        "",
        None,
        {"url": CERT_URL},
    ],
)
async def test_a_certificate_url_outside_the_topics_sns_host_is_never_fetched(aws, url):
    with pytest.raises(SnsMessageError, match="SigningCertURL"):
        await sns.verify_message({**sign(notification()), "SigningCertURL": url})
    assert aws.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:sns:s3-us-west-2:123456789012:MyTopic",
        "arn:aws-iso:sns:us-iso-east-1:123456789012:MyTopic",
        "arn:aws:sqs:us-west-2:123456789012:MyTopic",
        "arn:aws:sns:us-west-2.example.net/:123456789012:MyTopic",
        "arn:aws:sns:us-west-2:1234:MyTopic",
        "arn:aws:sns:us-west-2:123456789012:",
        "arn:aws:sns:us-west-2:123456789012:MyTopic:extra",
        "arn:aws:sns:us-west-\u0662:123456789012:MyTopic",
        "MyTopic",
    ],
)
async def test_a_malformed_topic_arn_is_refused(aws, arn):
    with pytest.raises(SnsMessageError, match="TopicArn"):
        await sns.verify_message(sign(notification(TopicArn=arn)))
    assert aws.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "arn, host",
    [
        ("arn:aws-us-gov:sns:us-gov-west-1:123456789012:t", "sns.us-gov-west-1.amazonaws.com"),
        ("arn:aws-cn:sns:cn-north-1:123456789012:t", "sns.cn-north-1.amazonaws.com.cn"),
        ("arn:aws-eusc:sns:eusc-de-east-1:123456789012:t", "sns.eusc-de-east-1.amazonaws.eu"),
    ],
)
async def test_other_partitions_use_their_own_host(aws, arn, host):
    url = f"https://{host}/SimpleNotificationService-0a1b.pem"
    await sns.verify_message(sign(notification(TopicArn=arn, SigningCertURL=url)))
    await sns.confirm_subscription(confirmation(TopicArn=arn))
    assert [request.url.host for request in aws.requests] == [host, host]


@pytest.mark.asyncio
@pytest.mark.parametrize("minutes, accepted", [(-66, False), (-64, True), (4, True), (6, False)])
async def test_only_recent_messages_are_accepted(aws, minutes, accepted):
    message = sign(notification(Timestamp=timestamp(timedelta(minutes=minutes))))
    if accepted:
        await sns.verify_message(message)
        assert aws.urls() == [CERT_URL]
    else:
        with pytest.raises(SnsMessageError, match="Timestamp"):
            await sns.verify_message(message)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fields, reason",
    [
        ({"Type": "Other"}, "Type"),
        ({"Type": ["Notification"]}, "Type"),
        ({"Message": {"AlarmName": "x"}}, "Message"),
        ({"Message": "\ud800"}, "UTF-8"),
        ({"MessageId": 7}, "MessageId"),
        ({"MessageId": "a\nSubject\nb"}, "MessageId"),
        ({"Subject": "a\rb"}, "Subject"),
        ({"Timestamp": "yesterday"}, "Timestamp"),
        ({"Timestamp": "2026-01-01T00:00:00"}, "Timestamp"),
        ({"SignatureVersion": "3"}, "SignatureVersion"),
        ({"SignatureVersion": ["1"]}, "SignatureVersion"),
        ({"Signature": "not base64!"}, "Signature"),
        ({"Signature": "\u00e9"}, "Signature"),
        ({"Signature": None}, "Signature"),
    ],
)
async def test_a_malformed_field_is_refused_before_any_request(aws, fields, reason):
    with pytest.raises(SnsMessageError, match=reason):
        await sns.verify_message({**sign(notification()), **fields})
    assert aws.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["Message", "MessageId", "Timestamp", "TopicArn", "Type"])
async def test_a_missing_field_is_refused(aws, name):
    message = sign(notification())
    del message[name]
    with pytest.raises(SnsMessageError, match=name):
        await sns.verify_message(message)
    assert aws.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "pem, reason",
    [
        (functools.partial(certificate, ends=timedelta(minutes=-1)), "not currently valid"),
        (functools.partial(certificate, starts=timedelta(minutes=1)), "not currently valid"),
        (functools.partial(certificate, "ec"), "RSA"),
    ],
    ids=["expired", "not-yet-valid", "not-rsa"],
)
async def test_an_unusable_certificate_is_refused(aws, pem, reason):
    aws.pem = lambda request: httpx.Response(200, content=pem())
    with pytest.raises(SnsMessageError, match=reason):
        await sns.verify_message(sign(notification()))


def unreachable(request):
    raise httpx.ConnectError("no route", request=request)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        lambda request: httpx.Response(404),
        lambda request: httpx.Response(302, headers={"Location": "https://example.net/cert.pem"}),
        lambda request: httpx.Response(200, content=certificate() + b"\n" * 64 * 1024),
        lambda request: httpx.Response(200, text="<html>not a certificate</html>"),
        unreachable,
    ],
    ids=["404", "redirect", "oversize", "not-pem", "network-error"],
)
async def test_a_certificate_that_cannot_be_fetched_is_a_temporary_failure(aws, answer):
    good, aws.pem = aws.pem, answer
    with pytest.raises(SnsUnavailableError):
        await sns.verify_message(sign(notification()))
    assert aws.urls() == [CERT_URL]

    aws.pem = good  # the failure was not remembered
    await sns.verify_message(sign(notification()))


@pytest.mark.asyncio
async def test_a_certificate_is_fetched_once_and_its_dates_are_checked_every_time(aws, monkeypatch):
    await sns.verify_message(sign(notification()))
    await sns.verify_message(sign(notification()))
    assert aws.urls() == [CERT_URL]

    later = timedelta(days=301)
    monkeypatch.setattr(sns, "_utcnow", lambda: datetime.now(timezone.utc) + later)
    with pytest.raises(SnsMessageError, match="not currently valid"):
        await sns.verify_message(sign(notification(Timestamp=timestamp(later))))


@pytest.mark.asyncio
async def test_the_certificate_cache_is_bounded(aws):
    for number in range(sns.MAX_CACHED_CERTIFICATES + 5):
        url = f"https://{HOST}/SimpleNotificationService-{number:x}.pem"
        await sns.verify_message(sign(notification(SigningCertURL=url)))
    assert len(sns._certificates) == sns.MAX_CACHED_CERTIFICATES


@pytest.mark.asyncio
async def test_confirmation_requests_our_own_url_not_the_subscribe_url(aws):
    await sns.confirm_subscription(confirmation(SubscribeURL="https://example.net/steal", Token="a&b=c"))
    assert len(aws.requests) == 1
    request = aws.requests[0]
    assert request.method == "GET"
    assert str(request.url).startswith(CONFIRM_URL + "?")
    assert sorted(request.url.params.multi_items()) == [
        ("Action", "ConfirmSubscription"),
        ("Token", "a&b=c"),
        ("TopicArn", TOPIC_ARN),
        ("Version", "2010-03-31"),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        lambda request: httpx.Response(400),
        lambda request: httpx.Response(302, headers={"Location": "https://example.net/"}),
        unreachable,
    ],
    ids=["400", "redirect", "network-error"],
)
async def test_a_failed_confirmation_is_a_temporary_failure(aws, answer):
    aws.confirm = answer
    with pytest.raises(SnsUnavailableError):
        await sns.confirm_subscription(confirmation())
    assert len(aws.requests) == 1
