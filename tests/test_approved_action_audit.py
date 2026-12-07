"""Slack-approved actions leave a record of what actually ran (#207)."""
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from agent.core import DevOpsAgent
from services.incident_store import IncidentStore
from storage.memory_storage import MemoryStorage

APPROVER = {"slack_user_id": "U_ALICE", "slack_user_name": "alice"}


@pytest.fixture
def agent(monkeypatch):
    instance = DevOpsAgent()
    instance.incident_store = IncidentStore(MemoryStorage())
    monkeypatch.setattr(instance.notifier, "send_message", AsyncMock())
    return instance


def _records(agent, org="acme"):
    return agent.incident_store.list_approved_actions(org)


async def _run(agent, monkeypatch, result=None, error=None, command="kubectl rollout restart deploy/api -n prod"):
    async def run(cmd):
        if error is not None:
            raise error
        return result

    monkeypatch.setattr(agent.executor, "run", run)
    await agent.execute_approved_action("INC-7", command, org_id="acme", approved_by=APPROVER)


@pytest.mark.asyncio
async def test_success_is_recorded_with_approver_and_timing(agent, monkeypatch):
    await _run(
        agent,
        monkeypatch,
        {"success": True, "returncode": 0, "stdout": "deployment.apps/api restarted", "stderr": "",
         "command": "kubectl rollout restart deploy/api -n prod"},
    )
    [record] = _records(agent)
    assert record["event"] == "approved_action"
    assert record["incident_id"] == "INC-7" and record["org_id"] == "acme"
    assert record["outcome"] == "succeeded" and record["success"] is True
    assert record["returncode"] == 0
    assert record["stdout"] == "deployment.apps/api restarted"
    assert record["approved_by"] == APPROVER
    assert record["command"] == "kubectl rollout restart deploy/api -n prod"
    assert record["started_at"] <= record["finished_at"]
    assert record["duration_seconds"] >= 0


@pytest.mark.asyncio
async def test_failure_is_recorded(agent, monkeypatch):
    await _run(agent, monkeypatch, {"success": False, "returncode": 1, "stdout": "", "stderr": "not found"})
    [record] = _records(agent)
    assert record["outcome"] == "failed" and record["success"] is False
    assert record["returncode"] == 1 and record["stderr"] == "not found"


@pytest.mark.asyncio
async def test_emergency_stop_is_recorded(agent, monkeypatch):
    await _run(agent, monkeypatch, {"blocked": True, "emergency_stop": True, "message": "Agent emergency stop is active."})
    [record] = _records(agent)
    assert record["outcome"] == "emergency_stop" and record["success"] is False
    assert "emergency stop" in record["message"]


@pytest.mark.asyncio
async def test_unresolvable_reference_is_recorded_as_blocked(agent, monkeypatch):
    await _run(
        agent,
        monkeypatch,
        {"blocked": True, "success": False, "returncode": 1, "command": "agent-approval:" + "a" * 32,
         "message": "Approval reference is unavailable or does not match this organisation/target."},
        command="agent-approval:" + "a" * 32,
    )
    [record] = _records(agent)
    assert record["outcome"] == "blocked"
    assert record["reference"] == "agent-approval:" + "a" * 32


@pytest.mark.asyncio
async def test_executor_error_is_recorded_and_still_raised(agent, monkeypatch):
    with pytest.raises(RuntimeError):
        await _run(agent, monkeypatch, error=RuntimeError("ssh: connection refused"))
    [record] = _records(agent)
    assert record["outcome"] == "error"
    assert "connection refused" in record["message"]


@pytest.mark.asyncio
async def test_output_is_scrubbed(agent, monkeypatch):
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    await _run(agent, monkeypatch, {"success": True, "returncode": 0, "stdout": f"GITHUB_TOKEN={token}", "stderr": ""})
    [record] = _records(agent)
    assert token not in str(record)


@pytest.mark.asyncio
async def test_a_failed_audit_write_does_not_hide_the_result(agent, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(agent.incident_store, "save_log", broken)
    await _run(agent, monkeypatch, {"success": True, "returncode": 0, "stdout": "ok", "stderr": ""})
    agent.notifier.send_message.assert_awaited_once()
    assert "executed" in agent.notifier.send_message.await_args.args[0]


@pytest.mark.asyncio
async def test_records_are_listed_newest_first_and_per_org(agent, monkeypatch):
    for out in ("first", "second"):
        await _run(agent, monkeypatch, {"success": True, "returncode": 0, "stdout": out, "stderr": ""})
    records = _records(agent)
    assert [r["stdout"] for r in records] == ["second", "first"]
    assert _records(agent, org="other-org") == []
    assert len(agent.incident_store.list_approved_actions("acme", limit=1)) == 1


def test_audit_endpoint_lists_actions_applied(monkeypatch):
    from api import server

    store = IncidentStore(MemoryStorage())
    store.save_log("acme", "INC-7", "approved-action-20261204T090000000000.json", {"outcome": "succeeded"})
    store.save_log("acme", "INC-7", "collected_context.json", {"unrelated": True})
    monkeypatch.setattr(server, "incident_store", store)
    monkeypatch.setenv("API_ORG_TOKENS", "acme:viewer=acme-viewer")
    monkeypatch.delenv("API_AUTH_DISABLED", raising=False)
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    client = TestClient(server.app, raise_server_exceptions=False)
    body = client.get("/audit?org_id=acme", headers={"Authorization": "Bearer acme-viewer"}).json()
    assert body["actions_applied"] == [{"outcome": "succeeded"}]
