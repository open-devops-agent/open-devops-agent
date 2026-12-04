import time
from uuid import uuid4

import pytest
from unittest.mock import ANY

from services.approval_store import (
    CommandApprovalStore,
    approval_ttl,
    containment_approval_ttl,
    reference_expiry,
)
from storage.memory_storage import MemoryStorage
from tests.test_approval_lifecycle import backend, clock, retained_bytes
from tests.test_slack_approvers import approval_value, decisions, env, post_action


@pytest.fixture(autouse=True)
def unset_ttl(monkeypatch):
    monkeypatch.delenv("APPROVAL_TTL_SECONDS", raising=False)
    monkeypatch.delenv("CONTAINMENT_APPROVAL_TTL_SECONDS", raising=False)


def test_default_ttl_is_one_hour(clock):
    reference = CommandApprovalStore(MemoryStorage()).retain("default-operation")
    assert reference_expiry(reference) == int(clock[0]) + 3600


@pytest.mark.parametrize(
    "configured, expected",
    [("600", 600), ("60", 300), ("999999", 86400), ("not-a-number", 3600), ("", 3600)],
)
def test_configured_ttl_is_bounded(monkeypatch, configured, expected):
    monkeypatch.setenv("APPROVAL_TTL_SECONDS", configured)
    assert approval_ttl() == expected


def test_configured_ttl_is_respected(backend, clock, monkeypatch):
    storage, _ = backend
    monkeypatch.setenv("APPROVAL_TTL_SECONDS", "600")
    store = CommandApprovalStore(storage)
    reference = store.retain("short-operation")
    assert reference_expiry(reference) == int(clock[0]) + 600
    clock[0] += 600
    assert store.resolve(reference) is None


def test_reference_resolves_after_the_ttl_setting_changes(backend, clock, monkeypatch):
    storage, objects = backend
    store = CommandApprovalStore(storage)
    reference = store.retain("long-operation", ttl_seconds=4 * 3600)
    monkeypatch.setenv("APPROVAL_TTL_SECONDS", "300")
    clock[0] += 3 * 3600
    store.retain("later-operation")
    assert b"long-operation" in retained_bytes(objects)
    assert store.resolve(reference) == "long-operation"


def test_long_ttl_reference_expires_and_is_reclaimed(backend, clock):
    storage, objects = backend
    store = CommandApprovalStore(storage)
    reference = store.retain("unanswered-operation", ttl_seconds=4 * 3600)
    clock[0] += 4 * 3600
    assert store.resolve(reference) is None
    clock[0] += 3600
    store.cleanup()
    assert objects.list_keys("") == []


def test_containment_ttl_defaults_to_the_approval_ttl(monkeypatch):
    monkeypatch.setenv("APPROVAL_TTL_SECONDS", "900")
    assert containment_approval_ttl() == 900
    monkeypatch.setenv("CONTAINMENT_APPROVAL_TTL_SECONDS", "14400")
    assert containment_approval_ttl() == 14400


def test_reference_issued_under_the_previous_layout_still_resolves(clock):
    storage = MemoryStorage()
    created_at = int(clock[0]) - 1800
    expires_at = created_at + 3600
    identifier = f"{expires_at:08x}{0:04x}{uuid4().hex[:20]}"
    reference = f'agent-approval:{identifier} ("localhost")'
    window = created_at // 3600
    storage.put_json(
        f"default/approvals/v2/{window:08x}/0000/reserved.json",
        {"expires_at": expires_at},
    )
    storage.put_json(
        f"default/approvals/v2/{window:08x}/0000/{identifier}.json",
        {
            "org_id": "default",
            "reference": reference,
            "command": "legacy-layout-operation",
            "host": None,
            "created_at": created_at,
            "expires_at": expires_at,
        },
    )
    store = CommandApprovalStore(storage)
    store.retain("new-layout-operation")
    assert store.resolve(reference) == "legacy-layout-operation"


@pytest.mark.parametrize(
    "reference",
    [
        None,
        "",
        "kubectl get pods",
        "agent-approval:not-hex",
        "agent-approval:" + "g" * 32,
    ],
)
def test_reference_expiry_ignores_anything_that_is_not_a_reference(reference):
    assert reference_expiry(reference) is None


def expired_reference():
    expires_at = int(time.time()) - 60
    return f'agent-approval:{expires_at:08x}0000{uuid4().hex[:20]} ("10.0.0.5")'


def test_expired_click_is_explained_and_recorded_without_running(env):
    client, execute, store, _ = env
    reference = expired_reference()
    response = post_action(client, "approve_action", approval_value(command=reference))

    assert response.status_code == 200
    body = response.json()
    assert body["response_type"] == "ephemeral"
    assert body["replace_original"] is False
    assert "expired at" in body["text"]
    assert "UTC" in body["text"]
    assert "request it again" in body["text"]
    execute.assert_not_awaited()
    [record] = decisions(store)
    assert record["decision"] == "expired"
    assert record["command"] == reference


def test_unexpired_reference_is_approved_as_before(env):
    client, execute, store, _ = env
    expires_at = int(time.time()) + 600
    reference = f'agent-approval:{expires_at:08x}0000{uuid4().hex[:20]} ("10.0.0.5")'
    response = post_action(client, "approve_action", approval_value(command=reference))

    assert response.json()["text"].startswith("✅ Approved by")
    execute.assert_awaited_once_with(
        "INC-1", reference, org_id="org-a", approved_by={"slack_user_id": ANY, "slack_user_name": ANY}
    )
    assert decisions(store)[0]["decision"] == "approved"


def test_unlisted_user_on_an_expired_reference_is_still_refused(env, monkeypatch):
    client, execute, store, _ = env
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U_BOB")
    response = post_action(
        client,
        "approve_action",
        approval_value(command=expired_reference()),
        user_id="U_MALLORY",
    )

    assert "not an approver" in response.json()["text"]
    execute.assert_not_awaited()
    assert decisions(store)[0]["decision"] == "denied"
