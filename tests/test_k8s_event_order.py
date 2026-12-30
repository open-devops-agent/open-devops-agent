"""Event ordering in the Kubernetes collector: events without last_timestamp must not break collection."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from collectors.k8s import K8sCollector, _event_time

NOW = datetime(2026, 12, 30, 1, 0, tzinfo=timezone.utc)


def event(reason, last=None, event_time=None, first=None, created=None):
    return SimpleNamespace(
        reason=reason, message=f"{reason} happened", count=1,
        involved_object=SimpleNamespace(kind="Pod", name="api-1"),
        last_timestamp=last, event_time=event_time, first_timestamp=first,
        metadata=SimpleNamespace(creation_timestamp=created),
    )


def test_event_time_prefers_last_then_event_time_then_first_then_creation():
    assert _event_time(event("a", last=NOW, event_time=NOW - timedelta(hours=1))) == NOW
    assert _event_time(event("b", event_time=NOW)) == NOW
    assert _event_time(event("c", first=NOW)) == NOW
    assert _event_time(event("d", created=NOW)) == NOW
    assert _event_time(event("e")) < NOW


def test_naive_timestamps_compare_with_aware_ones():
    naive = datetime(2026, 12, 30, 2, 0)
    assert _event_time(event("a", last=naive)) > NOW


@pytest.mark.asyncio
async def test_collect_survives_events_without_last_timestamp():
    collector = K8sCollector()
    collector._loaded = True
    collector._client = MagicMock()
    collector._client.list_namespaced_pod.return_value = SimpleNamespace(items=[])
    collector._client.list_namespaced_event.return_value = SimpleNamespace(items=[
        event("OldBackOff", last=NOW - timedelta(minutes=30)),
        event("OOMKilling", event_time=NOW),  # newer API: last_timestamp unset
        event("Unknown"),
        event("Pulled", last=NOW - timedelta(minutes=5)),
    ])
    result = await collector.collect("default")
    assert "error" not in result
    assert [e["reason"] for e in result["events"]] == ["OOMKilling", "Pulled", "OldBackOff", "Unknown"]
