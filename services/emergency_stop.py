"""
Emergency stop that is switched at runtime, for every org or for one (#266).

The state is one JSON object in shared storage, so every worker sees it on its next
check and it survives a restart. ``AGENT_EMERGENCY_STOP`` is separate: it is a hard
stop that only a redeploy can lift (see ``tools.safety``).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from services.pii_scrubber import scrub_text
from storage import factory
from storage.base import StorageProvider

FILENAME = "emergency_stop.json"


class EmergencyStop:
    """``org_id=None`` is the global stop."""

    def __init__(self, storage: Optional[StorageProvider] = None):
        self.storage = storage or factory.get_storage()

    def _key(self, org_id: Optional[str]) -> str:
        # An org's keys always start with "<org>/", so no org can name the global one.
        return FILENAME if org_id is None else self.storage.org_prefix(org_id, FILENAME)

    def stop(self, org_id: Optional[str], reason: str, actor: str) -> dict:
        record = {
            "scope": "global" if org_id is None else "org",
            "reason": scrub_text(reason),
            "stopped_by": actor,
            "stopped_at": datetime.now(timezone.utc).isoformat(),
        }
        self.storage.put_json(self._key(org_id), record)
        return record

    def resume(self, org_id: Optional[str]) -> bool:
        """Lift the stop; False if there was none."""
        return self.storage.delete(self._key(org_id))

    def active(self, org_id: Optional[str]) -> List[dict]:
        """The stops that hold for the org: the global one, then its own."""
        scopes = [None] if org_id is None else [None, org_id]
        return [record for record in (self.storage.get_json(self._key(scope)) for scope in scopes) if record]
