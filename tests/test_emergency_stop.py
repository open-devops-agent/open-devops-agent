"""The emergency stop can be switched at runtime, for every org or for one, from the API and Slack (#266)."""
import asyncio
import hashlib
import hmac
import json
import time
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from api import server
from services.incident_store import IncidentStore
from services.org_context import current_org_id, org_credentials
from storage import factory
from storage.memory_storage import MemoryStorage
from tools.executor import SafeExecutor
from tools.safety import check_emergency_stop_for_tool, is_emergency_stop_active

SIGNING_SECRET = "test-slack-signing-secret"
ADMIN, ACME, VIEWER = ({"Authorization": f"Bearer {name}-token"} for name in ("admin", "acme", "viewer"))
WHY = {"reason": "bad rollout"}


@pytest.fixture
def storage(monkeypatch):
    storage = MemoryStorage()
    monkeypatch.setattr(factory, "get_storage", lambda: storage)
    monkeypatch.setattr(server, "incident_store", IncidentStore(storage=storage))
    return storage


@pytest.fixture
def said(monkeypatch):
    """(org, text) of every message sent to Slack."""
    said = []

    async def send_message(text, **_):
        said.append((current_org_id(), text))
        return True

    monkeypatch.setattr(server.notifier, "send_message", send_message)
    return said


@pytest.fixture
def client(storage, said, monkeypatch):
    for name in ("AGENT_EMERGENCY_STOP", "API_AUTH_DISABLED", "ORG_ID", "SLACK_AUTH_DISABLED", "METRICS_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("API_ADMIN_TOKEN", "admin-token")
    monkeypatch.setenv("API_ORG_TOKENS", "acme=acme-token,acme:viewer=viewer-token")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", SIGNING_SECRET)
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U_ALICE")
    return TestClient(server.app)


def stopped(org_id):
    with org_credentials(org_id):
        return is_emergency_stop_active()


def switches(storage, org_id):
    """(event, scope, actor, reason) of the org's audit trail."""
    events = IncidentStore(storage=storage).list_audit(org_id)
    return sorted((e["event"], e["scope"], e["actor"].split(":")[0], e["reason"]) for e in events)


def test_an_org_is_stopped_and_resumed_alone(client, storage, said):
    response = client.post("/orgs/acme/emergency-stop", json=WHY, headers=ACME)
    assert response.status_code == 200 and response.json()["status"] == "stopped"
    assert stopped("acme") and not stopped("globex")

    status = client.get("/status?org_id=acme", headers=VIEWER).json()
    [stop] = status["emergency_stops"]
    assert status["emergency_stop"] is True
    assert (stop["scope"], stop["reason"]) == ("org", "bad rollout")
    assert stop["stopped_by"].startswith("api:admin:") and "acme-token" not in stop["stopped_by"]
    assert stop["stopped_at"]
    assert client.get("/status?org_id=globex", headers=ADMIN).json()["emergency_stop"] is False

    assert client.delete("/orgs/acme/emergency-stop", headers=ACME).json()["status"] == "resumed"
    assert not stopped("acme")
    assert switches(storage, "acme") == [
        ("emergency_stop_resumed", "org", "api", None),
        ("emergency_stop_stopped", "org", "api", "bad rollout"),
    ]
    assert [org for org, _ in said] == ["acme", "acme"]
    assert "bad rollout" in said[0][1] and "lifted" in said[1][1]


def test_the_global_stop_holds_for_every_org(client, storage, said, monkeypatch):
    monkeypatch.setenv("ORG_ID", "ops")
    assert client.post("/emergency-stop", json=WHY, headers=ADMIN).status_code == 200
    assert stopped("acme") and stopped("globex")
    assert "devops_agent_emergency_stop 1.0" in client.get("/metrics").text

    # An org cannot lift it, and says so.
    lifted = client.delete("/orgs/acme/emergency-stop", headers=ACME).json()
    assert lifted["status"] == "not_stopped" and lifted["emergency_stop"] is True
    assert stopped("acme")

    assert client.delete("/emergency-stop", headers=ADMIN).json()["emergency_stop"] is False
    assert not stopped("acme")
    assert "devops_agent_emergency_stop 0.0" in client.get("/metrics").text
    assert [event[1] for event in switches(storage, "ops")] == ["global", "global"]
    assert [org for org, _ in said] == ["ops", "ops"]


@pytest.mark.parametrize("method", ["POST", "DELETE"])
def test_who_may_switch(client, method):
    def call(path, headers):
        return client.request(method, path, json=WHY, headers=headers).status_code

    assert call("/emergency-stop", {}) == 401
    assert call("/emergency-stop", ACME) == 403
    assert call("/orgs/acme/emergency-stop", VIEWER) == 403
    assert not stopped("acme")


@pytest.mark.parametrize("body", [{}, {"reason": ""}, {"reason": "  "}, {"reason": "x" * 501}])
def test_a_stop_needs_a_reason(client, body):
    assert client.post("/emergency-stop", json=body, headers=ADMIN).status_code == 422
    assert not stopped("acme")


def test_the_environment_stop_cannot_be_lifted_at_runtime(client, monkeypatch):
    monkeypatch.setenv("AGENT_EMERGENCY_STOP", "true")
    client.post("/emergency-stop", json=WHY, headers=ADMIN)
    left = client.delete("/emergency-stop", headers=ADMIN).json()
    assert left["status"] == "resumed" and left["emergency_stop"] is True
    assert [stop["scope"] for stop in left["emergency_stops"]] == ["environment"]
    assert stopped("acme")


def test_an_unreadable_state_counts_as_a_stop(storage, monkeypatch):
    monkeypatch.delenv("AGENT_EMERGENCY_STOP", raising=False)
    monkeypatch.setattr(storage, "get_json", MagicMock(side_effect=OSError("bucket gone")))
    assert is_emergency_stop_active()


def test_a_stop_blocks_changes_and_approved_actions_of_its_org(client):
    client.post("/orgs/acme/emergency-stop", json=WHY, headers=ACME)
    executor = SafeExecutor()
    executor._exec = AsyncMock(return_value={"success": True})
    for org_id, blocked in (("acme", True), ("globex", False)):
        with org_credentials(org_id):
            assert bool(check_emergency_stop_for_tool("run_kubectl")) is blocked
            assert check_emergency_stop_for_tool("get_k8s_context") is None
            result = asyncio.run(executor.run("kubectl rollout undo deployment/api"))
        assert bool(result.get("emergency_stop")) is blocked
    assert executor._exec.await_count == 1


def test_a_failed_audit_or_announcement_does_not_undo_the_stop(client, monkeypatch):
    monkeypatch.setattr(server.incident_store, "save_audit", MagicMock(side_effect=OSError("bucket gone")))
    monkeypatch.setattr(server.notifier, "send_message", AsyncMock(side_effect=OSError("Slack gone")))
    assert client.post("/orgs/acme/emergency-stop", json=WHY, headers=ACME).status_code == 200
    assert stopped("acme")


def command(client, text, user_id="U_ALICE", query="?org_id=acme", secret=SIGNING_SECRET):
    body = urlencode({"command": "/deagent", "text": text, "user_id": user_id}).encode()
    timestamp = str(int(time.time()))
    digest = hmac.new(secret.encode(), b"v0:" + timestamp.encode() + b":" + body, hashlib.sha256).hexdigest()
    return client.post(
        f"/slack/command{query}",
        content=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Slack-Request-Timestamp": timestamp,
            "X-Slack-Signature": f"v0={digest}",
        },
    )


def test_an_approver_stops_and_resumes_from_slack(client, storage, said):
    reply = command(client, " STOP  bad   rollout ").json()
    assert reply["response_type"] == "ephemeral" and "stopped" in reply["text"]
    assert stopped("acme") and not stopped("default")
    assert "lifted" in command(client, "resume").json()["text"]
    assert not stopped("acme")
    assert switches(storage, "acme") == [
        ("emergency_stop_resumed", "org", "slack", None),
        ("emergency_stop_stopped", "org", "slack", "bad   rollout"),
    ]
    assert len(said) == 2 and "slack:U_ALICE" in said[0][1]


def test_slack_stops_the_default_org_and_needs_no_reason(client, storage):
    command(client, "stop", query="")
    assert stopped("default") and not stopped("acme")
    assert switches(storage, "default") == [("emergency_stop_stopped", "org", "slack", "No reason given")]


def test_a_resume_says_what_still_stops_the_agent(client):
    client.post("/emergency-stop", json=WHY, headers=ADMIN)
    text = command(client, "resume").json()["text"]
    assert "no emergency stop of its own" in text and "still stopped: global" in text


@pytest.mark.parametrize("approvers, user_id", [("U_ALICE", "U_BOB"), ("", "U_BOB"), ("", "")])
def test_only_a_listed_approver_can_switch_from_slack(client, said, monkeypatch, approvers, user_id):
    monkeypatch.setenv("SLACK_APPROVER_IDS", approvers)
    assert "SLACK_APPROVER_IDS" in command(client, "stop now", user_id=user_id).json()["text"]
    assert not stopped("acme") and said == []


def test_an_unsigned_or_unknown_command_changes_nothing(client, said):
    assert command(client, "stop", secret="wrong").status_code == 401
    for text in ("", "stopp", "start"):
        assert "Usage" in command(client, text).json()["text"]
    assert not stopped("acme") and said == []


def test_a_secret_in_the_reason_is_redacted_everywhere(client, storage, said):
    token = "ghp_" + "a" * 30
    client.post("/orgs/acme/emergency-stop", json={"reason": f"leaked {token}"}, headers=ACME)
    status = client.get("/status?org_id=acme", headers=VIEWER).text
    assert "leaked [REDACTED_TOKEN]" in status
    assert token not in status + json.dumps(IncidentStore(storage=storage).list_audit("acme")) + said[0][1]
