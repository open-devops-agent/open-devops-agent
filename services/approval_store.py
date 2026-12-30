"""Retain exact approved commands behind bounded, org-scoped references."""

import hashlib
import json
import math
import os
import re
import time
from datetime import datetime, timezone
from typing import Optional, Tuple
from uuid import uuid4

import structlog

from services.org_context import current_org_id
from storage import factory
from storage.base import StorageProvider
from storage.azure_storage import AzureBlobStorage
from storage.gcs_storage import GCSStorage
from storage.local_storage import LocalStorage
from storage.memory_storage import MemoryStorage
from storage.s3_storage import S3Storage

log = structlog.get_logger()

APPROVAL_REFERENCE_PREFIX = "agent-approval:"
APPROVAL_TTL_SECONDS = 3600
MIN_APPROVAL_TTL_SECONDS = 300
MAX_APPROVAL_TTL_SECONDS = 86400
APPROVAL_WINDOW_SECONDS = 3600
APPROVAL_LAYOUT = "v3"
LEGACY_APPROVAL_LAYOUT = "v2"
APPROVALS_PER_WINDOW = 256
MAX_APPROVAL_RECORD_BYTES = 256 * 1024
APPROVAL_EXPIRY_CATEGORY = "approval_expiry"
MESSAGE_DECISION_CATEGORY = "message_decisions"
EXPIRY_NOTICE_SUMMARY_CHARS = 300
EXPIRY_NOTICE_RETENTION_SECONDS = 7 * 86400
LATE_APPROVAL_SECONDS = 900
MESSAGE_APPROVAL_SECONDS = 7 * 86400
# ``at`` can be up to 300 s behind Slack's message timestamp, and a click may be in progress elsewhere.
MESSAGE_DECISION_MARGIN_SECONDS = 3600


def bounded_ttl(value, default: int = APPROVAL_TTL_SECONDS) -> int:
    try:
        seconds = int(str(value).strip())
    except (TypeError, ValueError):
        seconds = default
    return min(max(seconds, MIN_APPROVAL_TTL_SECONDS), MAX_APPROVAL_TTL_SECONDS)


def approval_ttl() -> int:
    return bounded_ttl(os.getenv("APPROVAL_TTL_SECONDS", APPROVAL_TTL_SECONDS))


def containment_approval_ttl() -> int:
    default = approval_ttl()
    return bounded_ttl(os.getenv("CONTAINMENT_APPROVAL_TTL_SECONDS", default), default)


def reference_identifier(reference: str) -> Optional[str]:
    if not isinstance(reference, str) or not reference.startswith(APPROVAL_REFERENCE_PREFIX):
        return None
    identifier = reference[len(APPROVAL_REFERENCE_PREFIX) :].split(" ", 1)[0]
    if not re.fullmatch(r"[0-9a-f]{32}", identifier):
        return None
    return identifier


def reference_expiry(reference: str) -> Optional[int]:
    identifier = reference_identifier(reference)
    return None if identifier is None else int(identifier[:8], 16)


def message_too_old(message_ts: str) -> bool:
    """Whether a raw command on the Slack message sent at ``message_ts`` can no longer be approved.

    A timestamp that is not a finite number has no provable age, so it counts as too old.
    """
    try:
        age = time.time() - float(message_ts)
    except ValueError:
        return True
    return not math.isfinite(age) or age >= MESSAGE_APPROVAL_SECONDS


def format_utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%H:%M UTC on %Y-%m-%d")


def format_duration(seconds: float) -> str:
    minutes = max(0, int(seconds)) // 60
    hours, minutes = divmod(minutes, 60)
    if hours and minutes:
        return f"{hours}h {minutes}m"
    if hours:
        return f"{hours}h"
    return f"{minutes}m"


def notice_summary(message: str) -> str:
    summary = str(message or "").split("```", 1)[0].strip()
    if len(summary) > EXPIRY_NOTICE_SUMMARY_CHARS:
        summary = summary[: EXPIRY_NOTICE_SUMMARY_CHARS - 1].rstrip() + "…"
    return summary


def reminder_waits(record: dict, age: float) -> bool:
    """Whether a reminder that failed is not due again yet; ``age`` is the time since the expiry.

    Each wait doubles that age, so a webhook that stays broken gets about a dozen posts per record, not one per pass.
    """
    return age < 2 * record.get("failed_after", 0)


def reminder_finished(record: dict, age: float, sent: bool) -> bool:
    """Whether a reminder needs no further post: Slack took it, or it still fails a week after the expiry."""
    if sent:
        return True
    if age >= EXPIRY_NOTICE_RETENTION_SECONDS:
        log.error("expiry_reminder_given_up", reference=record.get("reference"), action_id=record.get("action_id"))
        return True
    record["failed_after"] = int(age)
    return False


class ApprovalExpiryNotices:
    def __init__(self, storage: Optional[StorageProvider] = None):
        self.storage = storage or factory.get_storage()

    def key(self, org_id: str, identifier: str) -> str:
        return f"{self.storage.org_prefix(org_id, APPROVAL_EXPIRY_CATEGORY)}/{identifier}.json"

    def track(self, reference: str, message: str) -> bool:
        identifier = reference_identifier(reference)
        if identifier is None:
            return False
        org_id = current_org_id()
        self.storage.put_json(
            self.key(org_id, identifier),
            {
                "org_id": org_id,
                "reference": reference,
                "summary": notice_summary(message),
                "requested_at": int(time.time()),
                "expires_at": int(identifier[:8], 16),
            },
        )
        return True

    def requested_at(self, reference: str, org_id: Optional[str] = None) -> Optional[int]:
        identifier = reference_identifier(reference)
        if identifier is None:
            return None
        record = self.storage.get_json(self.key(org_id or current_org_id(), identifier))
        if not isinstance(record, dict) or record.get("reference") != reference:
            return None
        requested_at = record.get("requested_at")
        return requested_at if isinstance(requested_at, int) else None

    def forget(self, reference: str) -> None:
        identifier = reference_identifier(reference)
        if identifier is not None:
            self.storage.delete(self.key(current_org_id(), identifier))

    async def remind(self, notifier, org_id: str, now: Optional[float] = None) -> int:
        now = time.time() if now is None else now
        sent = 0
        for key in self.storage.list_keys(self.storage.org_prefix(org_id, APPROVAL_EXPIRY_CATEGORY)):
            record = self.storage.get_json(key)
            if not isinstance(record, dict):
                continue
            expires_at = record.get("expires_at")
            if not isinstance(expires_at, int):
                self.storage.delete(key)
                continue
            if record.get("reminded_at"):
                if now - expires_at > EXPIRY_NOTICE_RETENTION_SECONDS:
                    self.storage.delete(key)
                continue
            if expires_at > now or reminder_waits(record, now - expires_at):
                continue
            summary = record.get("summary") or "An approval request"
            accepted = await notifier.send_message(
                f"⌛ This approval expired unanswered at {format_utc(expires_at)}; nothing was run.\n"
                f"{summary}\n"
                "Ask the agent to request it again if it is still needed.",
                severity="warning",
            )
            if reminder_finished(record, now - expires_at, accepted):
                record["reminded_at"] = int(now)
            self.storage.put_json(key, record)
            sent += int(accepted)
        return sent


def _decision_record(decision: str, user_id: str) -> dict:
    return {"decision": decision, "slack_user_id": user_id, "at": int(time.time())}


class CommandApprovalStore:
    def __init__(self, storage: Optional[StorageProvider] = None):
        self.storage = storage or factory.get_storage()

    def _create_atomically(self, key: str, record: dict) -> bool:
        if isinstance(self.storage, S3Storage):
            # Approval claims must never use S3Storage's compatibility fallback,
            # which checks existence before writing and cannot serialize claims.
            from botocore.exceptions import ClientError, ParamValidationError

            try:
                self.storage._client.put_object(
                    Bucket=self.storage.bucket,
                    Key=key,
                    Body=json.dumps(record, indent=2).encode(),
                    ContentType="application/json",
                    IfNoneMatch="*",
                )
                return True
            except ParamValidationError as exc:
                raise RuntimeError(
                    "Approval storage requires atomic conditional writes"
                ) from exc
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") in {
                    "PreconditionFailed",
                    "ConditionalRequestConflict",
                }:
                    return False
                raise
        if type(self.storage).put_json_if_absent is StorageProvider.put_json_if_absent:
            raise RuntimeError("Approval storage requires atomic conditional writes")
        return self.storage.put_json_if_absent(key, record)

    def _prefix(self) -> str:
        return self.storage.org_prefix(current_org_id(), "approvals") + "/"

    def _replace_s3(self, key: str, record: dict, etag: str) -> bool:
        """Replace an existing object version; never create a missing object."""
        from botocore.exceptions import ClientError, ParamValidationError

        try:
            self.storage._client.put_object(
                Bucket=self.storage.bucket,
                Key=key,
                Body=json.dumps(record, indent=2).encode(),
                ContentType="application/json",
                IfMatch=etag,
            )
            return True
        except ParamValidationError as exc:
            raise RuntimeError(
                "Approval storage requires atomic conditional replacement"
            ) from exc
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {
                "PreconditionFailed",
                "ConditionalRequestConflict",
                "NoSuchKey",
                "404",
            }:
                return False
            raise

    def _consume_existing(self, key: str, expected: dict) -> bool:
        """Grant execution only by atomically consuming the current payload.

        Cached data and a missing claim marker convey no authority. Cloud
        replacement requires the version of a still-existing matching payload;
        deleting the resulting terminal record cannot restore that version.
        """
        if isinstance(self.storage, MemoryStorage):
            with self.storage._lock:
                raw = self.storage._objects.get(key)
                if raw is None or json.loads(raw) != expected:
                    return False
                del self.storage._objects[key]
                return True

        if isinstance(self.storage, LocalStorage):
            return self.storage.consume_json_if_equal(key, expected)

        terminal = {"consumed": True, "expires_at": expected["expires_at"]}
        if isinstance(self.storage, S3Storage):
            from botocore.exceptions import ClientError

            try:
                response = self.storage._client.get_object(
                    Bucket=self.storage.bucket, Key=key
                )
                if json.loads(response["Body"].read()) != expected:
                    return False
                return self._replace_s3(key, terminal, response["ETag"])
            except self.storage._client.exceptions.NoSuchKey:
                return False
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") in {"NoSuchKey", "404"}:
                    return False
                raise

        if isinstance(self.storage, GCSStorage):
            from google.api_core.exceptions import NotFound, PreconditionFailed

            try:
                blob = self.storage._bucket.blob(key)
                blob.reload()
                generation = blob.generation
                if not generation:
                    raise RuntimeError(
                        "Approval storage requires an existing object generation"
                    )
                raw = blob.download_as_bytes(if_generation_match=generation)
                if json.loads(raw) != expected:
                    return False
                blob.upload_from_string(
                    json.dumps(terminal),
                    content_type="application/json",
                    if_generation_match=generation,
                )
                return True
            except (NotFound, PreconditionFailed):
                return False

        if isinstance(self.storage, AzureBlobStorage):
            from azure.core import MatchConditions
            from azure.core.exceptions import (
                ResourceModifiedError,
                ResourceNotFoundError,
            )

            try:
                blob = self.storage._container_client.get_blob_client(key)
                etag = blob.get_blob_properties().etag
                if not etag:
                    raise RuntimeError(
                        "Approval storage requires an existing object ETag"
                    )
                raw = blob.download_blob(
                    etag=etag, match_condition=MatchConditions.IfNotModified
                ).readall()
                if json.loads(raw) != expected:
                    return False
                blob.upload_blob(
                    json.dumps(terminal).encode(),
                    overwrite=True,
                    etag=etag,
                    match_condition=MatchConditions.IfNotModified,
                )
                return True
            except (ResourceModifiedError, ResourceNotFoundError):
                return False
        raise RuntimeError(
            "Approval storage requires atomic consumption of existing state"
        )

    def cleanup(self) -> None:
        """Reclaim expired payloads/claims and old admission slots on access."""
        now = time.time()
        current_window = int(now) // APPROVAL_WINDOW_SECONDS
        prefix = self._prefix()
        for key in self.storage.list_keys(prefix):
            relative = key[len(prefix) :]
            # Untimed records from the old adapter cannot safely authorize work.
            expired = bool(re.fullmatch(r"[0-9a-f]{32}\.json", relative))
            match = re.fullmatch(
                r"(v2|v3)/([0-9a-f]{8})/[0-9a-f]{4}/(reserved\.json|[0-9a-f]{32}\.(?:json|claim))",
                relative,
            )
            if match:
                layout, filename = match.group(1), match.group(3)
                oldest_window = (
                    current_window - 1 if layout == LEGACY_APPROVAL_LAYOUT else current_window
                )
                expired = int(match.group(2), 16) < oldest_window or (
                    filename != "reserved.json" and int(filename[:8], 16) <= now
                )
            if expired:
                removed = self.storage.delete(key)
                if not removed and self.storage.exists(key):
                    raise RuntimeError(
                        "Approval cleanup failed; refusing additional retained state"
                    )

    def retain(
        self,
        command: str,
        host: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        operation: Optional[dict] = None,
    ) -> str:
        """Admit a bounded, expiring operation without reusing a live slot.

        An ``operation`` is run by the agent, not a shell: ``command`` then only describes it. It is the
        reference's label, never cut, because the approver has to read all of what the button runs.
        """
        self.cleanup()
        org_id = current_org_id()
        ttl = approval_ttl() if ttl_seconds is None else bounded_ttl(ttl_seconds)
        created_at = int(time.time())
        expires_at = created_at + ttl
        window = expires_at // APPROVAL_WINDOW_SECONDS
        target_label = json.dumps(command if operation else str(host or "localhost")[:128])
        for slot in range(APPROVALS_PER_WINDOW):
            identifier = f"{expires_at:08x}{slot:04x}{uuid4().hex[:20]}"
            reference = f"{APPROVAL_REFERENCE_PREFIX}{identifier} ({target_label})"
            record = {
                "org_id": org_id,
                "reference": reference,
                # Never both: `resolve` must not hand the description of an operation to a shell.
                **({"operation": operation} if operation else {"command": command}),
                "host": host,
                "created_at": created_at,
                "expires_at": expires_at,
            }
            if len(json.dumps(record, indent=2).encode()) > MAX_APPROVAL_RECORD_BYTES:
                raise ValueError("Approval record exceeds the retained size limit")
            prefix = f"{self._prefix()}{APPROVAL_LAYOUT}/{window:08x}/{slot:04x}/"
            if not self._create_atomically(
                prefix + "reserved.json", {"expires_at": expires_at}
            ):
                continue
            key = prefix + identifier + ".json"
            if isinstance(self.storage, S3Storage):
                # Some compatible servers accept If-Match on an absent key.
                # Verify this essential fencing precondition before retaining
                # executable content; a successful missing-key write is unsafe.
                if self._replace_s3(
                    key, {"expires_at": expires_at}, '"' + "0" * 32 + '"'
                ):
                    self.storage.delete(key)
                    raise RuntimeError(
                        "Approval storage lacks atomic existing-object replacement"
                    )
            self.storage.put_json(key, record)
            if time.time() >= expires_at:
                self.storage.delete(key)
                raise RuntimeError("Approval expired during retention")
            return reference
        raise RuntimeError(
            "Approval capacity exhausted; request a new approval in the next window"
        )

    def resolve(self, reference: str) -> Optional[str]:
        """Spend a reference to a shell command and return the command; None for any other reference."""
        return self._spend(reference, "command", str)

    def resolve_operation(self, reference: str) -> Optional[dict]:
        """Spend a reference to an ``operation`` and return it; None for any other reference."""
        return self._spend(reference, "operation", dict)

    def _spend(self, reference: str, field: str, kind: type):
        """Atomically spend a matching, unexpired reference before execution.

        A failed execution also spends the reference. Consumption requires
        authoritative payload state, independently of wall clocks and cleanup.
        """
        self.cleanup()
        expires_at = reference_expiry(reference)
        if expires_at is None:
            return None
        identifier = reference[len(APPROVAL_REFERENCE_PREFIX) :].split(" ", 1)[0]
        if time.time() >= expires_at:
            return None
        org_id = current_org_id()
        slot = int(identifier[8:12], 16)
        candidates = (
            (APPROVAL_LAYOUT, expires_at // APPROVAL_WINDOW_SECONDS),
            (
                LEGACY_APPROVAL_LAYOUT,
                (expires_at - APPROVAL_WINDOW_SECONDS) // APPROVAL_WINDOW_SECONDS,
            ),
        )
        key, record = "", None
        for layout, window in candidates:
            key = f"{self._prefix()}{layout}/{window:08x}/{slot:04x}/{identifier}.json"
            record = self.storage.get_json(key)
            if isinstance(record, dict):
                break
        if not isinstance(record, dict):
            return None
        if (
            record.get("org_id") != org_id
            or record.get("reference") != reference
            or record.get("expires_at") != expires_at
        ):
            return None
        retained = record.get(field)
        if not isinstance(retained, kind) or not retained:
            return None
        ApprovalExpiryNotices(self.storage).forget(reference)
        if not self._consume_existing(key, record):
            return None
        # A caller may have paused across expiry before consuming the payload.
        if time.time() >= expires_at:
            self.storage.delete(key)
            return None
        self.storage.delete(key)
        return retained

    def _rejection_key(self, identifier: str) -> str:
        """Beside the payload, under the name ``cleanup`` removes when the reference expires."""
        window = int(identifier[:8], 16) // APPROVAL_WINDOW_SECONDS
        return f"{self._prefix()}{APPROVAL_LAYOUT}/{window:08x}/{identifier[8:12]}/{identifier}.claim"

    def reject(self, reference: str, user_id: str) -> bool:
        """Spend a reference without running it, and keep who rejected it.

        Returns whether the request is rejected, now or earlier; False means that
        the reference was already gone for another reason.
        """
        if self.resolve(reference) is None and self.resolve_operation(reference) is None:
            return self.rejection(reference) is not None
        try:
            key = self._rejection_key(reference_identifier(reference))
            self.storage.put_json(key, _decision_record("rejected", user_id))
        except Exception as exc:  # the reference is spent, which is what stops the change
            log.warning("approval_rejection_not_saved", error=str(exc))
        return True

    def rejection(self, reference: str) -> Optional[dict]:
        """Who rejected a reference and when; None if nobody did or it cannot be read."""
        try:
            return self.storage.get_json(self._rejection_key(reference_identifier(reference)))
        except Exception as exc:  # the reference is spent, which is what stops the change
            log.warning("approval_rejection_unreadable", error=str(exc))
            return None

    def decide_message(self, message: Tuple[str, str], decision: str, user_id: str) -> Optional[dict]:
        """Keep the decision on the Slack message (channel, timestamp) of a raw command.

        Returns the decision found there, or None for the first one. A rejection
        replaces an approval, and nothing replaces a rejection.
        """
        digest = hashlib.sha256(json.dumps(message).encode()).hexdigest()
        key = self.storage.org_prefix(current_org_id(), MESSAGE_DECISION_CATEGORY, f"{digest}.json")
        record = _decision_record(decision, user_id)
        if self._create_atomically(key, record):
            return None
        earlier = self.storage.get_json(key)
        if not isinstance(earlier, dict):
            raise RuntimeError("The decision on this message cannot be read")
        if decision == "rejected" and earlier["decision"] != "rejected":
            self.storage.put_json(key, record)
        return earlier

    def prune_message_decisions(self, org_id: str) -> None:
        """Delete decisions on messages that are too old to approve.

        A record whose age is unknown is kept: it may be a rejection that still counts.
        """
        cutoff = time.time() - MESSAGE_APPROVAL_SECONDS - MESSAGE_DECISION_MARGIN_SECONDS
        for key in self.storage.list_keys(self.storage.org_prefix(org_id, MESSAGE_DECISION_CATEGORY) + "/"):
            try:
                record = self.storage.get_json(key)
                if not isinstance(record, dict) or type(record.get("at")) is not int:
                    raise ValueError("The record has no integer time")
                if record["at"] < cutoff:
                    self.storage.delete(key)
            except Exception as exc:
                log.warning("message_decision_kept", key=key, error=str(exc))
