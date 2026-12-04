"""
Reject replayed webhook deliveries (#194).

An HMAC signature covers the body, so a captured request stays valid forever:
anyone who can read one out of a proxy log, a load balancer or a HAR file can
send it again and re-run the agent with the org's credentials and LLM budget.

The senders that stamp a delivery id are the ones we can recognise. The first
accepted delivery claims a marker for ``(org, source, delivery id)`` and a
repeat inside ``WEBHOOK_DELIVERY_TTL_SEC`` is reported as a duplicate instead of
being handled again.

Markers follow the ``AlertDeduper`` pattern: they live outside the queue, are
keyed by ``org_prefix``, and are claimed with ``put_json_if_absent`` so two
replicas cannot both accept the same delivery.
"""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from typing import Optional, Tuple

import structlog

from storage.base import StorageProvider
from storage.factory import get_storage

log = structlog.get_logger()

DEFAULT_TTL_SEC = 24 * 3600
CATEGORY = "webhook_delivery"
# The value comes from the sender, so bound it before it becomes a key and an
# echoed field: a delivery id is not always a small UUID.
MAX_ID_LENGTH = 200


def delivery_ttl_seconds() -> int:
    """How long a delivery id is remembered. 0 disables the check."""
    try:
        return max(0, int(os.getenv("WEBHOOK_DELIVERY_TTL_SEC", str(DEFAULT_TTL_SEC))))
    except ValueError:
        return DEFAULT_TTL_SEC


def delivery_digest(source: str, delivery_id: str) -> str:
    """Stable, filename-safe digest of one delivery id."""
    material = f"{source}:{delivery_id[:MAX_ID_LENGTH]}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class DeliveryLedger:
    def __init__(self, storage: Optional[StorageProvider] = None):
        self.storage = storage or get_storage()

    def claim(
        self, org_id: str, source: str, delivery_id: str, ttl: Optional[int] = None
    ) -> Tuple[bool, dict]:
        """Claim a delivery. Returns ``(fresh, marker)``.

        ``fresh`` is True when the caller should handle this delivery. A repeat
        seen inside the window returns ``(False, marker_of_the_first_sighting)``.

        ``ttl`` overrides the delivery TTL. A sender with no delivery id is
        recognised by its signature instead, which only needs to survive the
        timestamp window: past that the request is refused as stale anyway.
        """
        window = delivery_ttl_seconds() if ttl is None else max(0, ttl)
        if window == 0 or not delivery_id:
            return True, {}

        key = self.storage.org_prefix(
            org_id, CATEGORY, f"{source}-{delivery_digest(source, delivery_id)}.json"
        )
        now = datetime.now(timezone.utc)
        marker = {
            "source": source,
            "delivery_id": delivery_id[:MAX_ID_LENGTH],
            "received_at": now.isoformat(),
        }
        if self.storage.put_json_if_absent(key, marker):
            return True, {**marker, "key": key}

        existing = self.storage.get_json(key) or {}
        try:
            received = datetime.fromisoformat(existing["received_at"])
        except (KeyError, TypeError, ValueError):
            received = None
        if received is not None and (now - received).total_seconds() < window:
            log.info(
                "Duplicate webhook delivery ignored",
                org_id=org_id,
                source=source,
                delivery_id=marker["delivery_id"],
            )
            return False, existing

        # Past the TTL, or a marker we cannot read: a sender may reuse an id, so
        # treat this as the first sighting again rather than dropping the event.
        self.storage.put_json(key, marker)
        return True, {**marker, "key": key}

    def release(self, marker: dict) -> bool:
        """Give a delivery id back to its sender.

        A claim is taken before the handler runs, so a handler that fails would
        otherwise answer the sender's redelivery with ``duplicate`` for the whole
        window: the sender retries with the same id, and the event is lost.
        Deleting the marker makes that retry look like a first sighting again.

        The key rides on the returned marker rather than being written into it, so
        the stored record is exactly what it was.
        """
        key = (marker or {}).get("key")
        if not key:
            return False
        return self.storage.delete(key)
