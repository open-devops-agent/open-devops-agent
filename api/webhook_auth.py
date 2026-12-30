"""
Webhook and Slack request signature verification.
"""
import hashlib
import hmac
import logging
import os
import time
from typing import Optional
from urllib.parse import unquote_plus


def _signatures_equal(expected: str, provided: str) -> bool:
    """Compare signatures in constant time, failing closed on malformed input.

    ``hmac.compare_digest`` raises ``TypeError`` when a ``str`` argument holds
    non-ASCII characters (or when only one argument is a ``str``). Header values reach us
    latin-1-decoded, so an unauthenticated caller can trigger that with a
    malformed signature header. Treat anything the primitive refuses to compare
    as a mismatch instead of letting it escape as a 500.

    Only a byte-for-byte match returns ``True``: the provided signature is never
    sanitised, re-encoded lossily or truncated to make it comparable. Nothing
    about the secret leaks here either — ``compare_digest`` validates its
    arguments before comparing, so the timing of the ``TypeError`` depends only
    on the caller's own input.
    """
    try:
        return hmac.compare_digest(expected, provided)
    except TypeError:
        return False


def verify_hmac_sha256_signature(payload: bytes, signature: str, secret: str) -> bool:
    if not secret or not signature:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return _signatures_equal(expected, signature)


def get_webhook_secret() -> str:
    return os.getenv("WEBHOOK_SECRET", "")


def _env_flag(name: str) -> bool:
    return os.getenv(name, "false").strip().lower() in ("true", "1", "yes")


def webhook_auth_disabled() -> bool:
    """Explicit opt-out: accept /webhook/* requests while WEBHOOK_SECRET is unset (#64).

    Only applies while no secret is configured; a configured secret is always verified.
    """
    return _env_flag("WEBHOOK_AUTH_DISABLED")


def slack_auth_disabled() -> bool:
    """Explicit opt-out: accept /slack/action requests while SLACK_SIGNING_SECRET is unset (#64).

    Only applies while no signing secret is configured; a configured secret is always verified.
    """
    return _env_flag("SLACK_AUTH_DISABLED")


def verify_webhook_request(payload: bytes, signature: Optional[str]) -> bool:
    """Verify webhook using WEBHOOK_SECRET and X-Hub-Signature-256 / X-Webhook-Signature."""
    secret = get_webhook_secret()
    if not secret:
        return True
    if not signature:
        return False
    return verify_hmac_sha256_signature(payload, signature, secret)


def verify_static_webhook_token(token: Optional[str], secret: Optional[str] = None) -> bool:
    """GitLab-style shared secret (X-Gitlab-Token), compared in constant time."""
    expected = secret if secret is not None else get_webhook_secret()
    if not expected:
        return True
    if not token:
        return False
    return _signatures_equal(expected, token)


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    """Token from an ``Authorization: Bearer <token>`` header, or None.

    Alertmanager and Grafana cannot sign the request body; they send a fixed
    bearer credential instead, which is checked like a static webhook token.
    """
    if not authorization:
        return None
    scheme, _, token = authorization.strip().partition(" ")
    if scheme.lower() != "bearer":
        return None
    return token.strip() or None


def verify_webhook_auth(
    payload: bytes,
    signature: Optional[str] = None,
    static_token: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> bool:
    """Accept HMAC signature or a static token (GitLab Secret token, bearer token)."""
    secret = get_webhook_secret()
    if not secret:
        return True
    if signature and verify_signed_payload(payload, signature, secret, timestamp):
        return True
    if static_token and verify_static_webhook_token(static_token, secret):
        return True
    return False


def get_slack_signing_secret() -> str:
    return os.getenv("SLACK_SIGNING_SECRET", "")


def verify_slack_signature(
    body: bytes,
    timestamp: Optional[str],
    signature: Optional[str],
    signing_secret: Optional[str] = None,
    max_age_seconds: int = 300,
) -> bool:
    secret = signing_secret or get_slack_signing_secret()
    if not secret:
        return True
    if not timestamp or not signature:
        return False
    try:
        if abs(time.time() - int(timestamp)) > max_age_seconds:
            return False
    except (TypeError, ValueError):
        return False

    try:
        decoded_body = body.decode()
    except UnicodeDecodeError:
        # Slack signs the UTF-8 request body, so a body that is not UTF-8 cannot
        # carry a signature we would accept. Fail closed rather than decoding
        # with errors="replace"/"ignore", which would change the base string —
        # and therefore the computed signature — for legitimate traffic too.
        return False

    basestring = f"v0:{timestamp}:{decoded_body}"
    expected = "v0=" + hmac.new(
        secret.encode(), basestring.encode(), hashlib.sha256
    ).hexdigest()
    return _signatures_equal(expected, signature)


# ─── Timestamped signatures and delivery ids (#194) ───────────────────────────

DEFAULT_TIMESTAMP_AGE_SEC = 300


def timestamp_age_sec() -> int:
    """How old a signed webhook may be, from ``WEBHOOK_TIMESTAMP_AGE_SEC``.

    Bounded like the delivery TTL: a negative window would reject every request
    in a way that reads like a signature failure, so it is clamped to 0, which
    refuses them outright instead of pretending the secret is wrong.
    """
    try:
        return max(
            0, int(os.getenv("WEBHOOK_TIMESTAMP_AGE_SEC", str(DEFAULT_TIMESTAMP_AGE_SEC)))
        )
    except ValueError:
        return DEFAULT_TIMESTAMP_AGE_SEC


def timestamp_required() -> bool:
    """Whether a signed webhook must also carry ``X-Webhook-Timestamp`` (#194).

    Off by default so existing senders keep working. When on, a request whose
    signature covers only the body is refused: that signature never expires.
    """
    value = os.getenv("WEBHOOK_REQUIRE_TIMESTAMP", "false").strip().lower()
    return value in ("1", "true", "yes", "on")


def signature_basestring(timestamp: str, payload: bytes) -> bytes:
    """The bytes a timestamped signature covers: ``"{timestamp}.{body}"``.

    Same scheme Stripe and Slack use. The body stays bytes so a payload that is
    not UTF-8 still has a signature we can compute and compare byte for byte.
    """
    return f"{timestamp}.".encode() + payload


def verify_timestamped_signature(
    payload: bytes,
    timestamp: Optional[str],
    signature: Optional[str],
    secret: str,
    max_age_seconds: Optional[int] = None,
) -> bool:
    """Verify HMAC over ``"{timestamp}.{body}"``, refusing a stale timestamp.

    The window is what makes a captured request stop being useful, so the age is
    checked before the signature: an old request is rejected even when it is
    signed correctly. ``max_age_seconds`` defaults to ``WEBHOOK_TIMESTAMP_AGE_SEC``
    at call time, so an operator who sets it is actually obeyed.
    """
    if not secret or not signature or not timestamp:
        return False
    try:
        sent = int(timestamp)
    except (TypeError, ValueError):
        return False
    window = timestamp_age_sec() if max_age_seconds is None else max(0, max_age_seconds)
    if abs(time.time() - sent) > window:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode(), signature_basestring(str(sent), payload), hashlib.sha256
    ).hexdigest()
    return _signatures_equal(expected, signature)


def verify_signed_payload(
    payload: bytes,
    signature: Optional[str],
    secret: str,
    timestamp: Optional[str] = None,
) -> bool:
    """HMAC over the body, or over ``timestamp.body`` when a timestamp is sent.

    With ``WEBHOOK_REQUIRE_TIMESTAMP`` on, an untimestamped request is refused
    here rather than further up, so every caller gets the same answer.
    """
    if not secret or not signature:
        return False
    if timestamp:
        return verify_timestamped_signature(payload, timestamp, signature, secret)
    if timestamp_required():
        return False
    return verify_hmac_sha256_signature(payload, signature, secret)


# ─── Query-string tokens ──────────────────────────────────────────────────────


class QueryTokenFilter(logging.Filter):
    """Hide the ``token`` query parameter in uvicorn's access log.

    SNS and Azure action groups cannot send headers, so their webhook URLs carry the
    secret, and uvicorn logs every request's path with its query string.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        # uvicorn's arguments: client address, method, path with query, HTTP version, status
        args = record.args
        if isinstance(args, tuple) and len(args) == 5 and isinstance(args[2], str):
            record.args = (*args[:2], _hide_query_token(args[2]), *args[3:])
        return True


def _hide_query_token(path: str) -> str:
    route, mark, query = path.partition("?")
    parameters = []
    for parameter in query.split("&"):
        name = parameter.partition("=")[0]
        # Any spelling of the name: a sender with "TOKEN=" is refused, but its secret must still not be logged.
        hidden = unquote_plus(name).strip().lower() == "token"
        parameters.append(f"{name}=***" if hidden else parameter)
    return route + mark + "&".join(parameters)


_query_token_filter = QueryTokenFilter()


def hide_query_tokens_in_access_log() -> None:
    """Install the filter; repeated calls add it once."""
    logging.getLogger("uvicorn.access").addFilter(_query_token_filter)
