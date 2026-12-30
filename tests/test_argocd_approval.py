"""An ArgoCD request approved in Slack runs through the ArgoCD client, never through a shell (#304)."""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from agent.core import DevOpsAgent
from api import server
from services.incident_store import IncidentStore
from services.org_config import OrgConfig
from storage.memory_storage import MemoryStorage
from tests.test_slack_approvers import SIGNING_SECRET, post_action
from tools.argocd_tools import ArgoCDTools

ARGOCD = "https://argocd.example"
SLACK = "https://slack.example/webhook"
SYNC = ("sync_argocd_app", {"app_name": "web", "dry_run": False})
PRUNE = ("sync_argocd_app", {"app_name": "web", "dry_run": False, "prune": True})
ROLLBACK = ("rollback_argocd_app", {"app_name": "web", "revision": "abc1234def"})
REQUESTS = pytest.mark.parametrize("request_", [SYNC, PRUNE, ROLLBACK], ids=["sync", "prune", "rollback"])


@pytest.fixture
def desk(monkeypatch):
    """An agent whose ArgoCD server, Slack and shell are recorders."""
    storage = MemoryStorage()
    monkeypatch.setattr("storage.factory.get_storage", lambda: storage)
    monkeypatch.setattr("services.org_context.OrgConfig", lambda: OrgConfig(storage=storage))
    for name in ("AGENT_EMERGENCY_STOP", "AUTO_APPLY", "ORG_ID", "SLACK_APPROVER_IDS", "APPROVAL_TTL_SECONDS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SLACK_SIGNING_SECRET", SIGNING_SECRET)
    monkeypatch.setenv("SLACK_WEBHOOK_URL", SLACK)
    monkeypatch.setenv("ARGOCD_SERVER_URL", ARGOCD)
    desk = SimpleNamespace(posts=[], calls=[], sync_status=200, storage=storage)

    def receive(request):
        body = json.loads(request.content) if request.content else None
        if str(request.url) == SLACK:
            desk.posts.append(body)
            return httpx.Response(200)
        desk.calls.append((request.method, request.url.path, body))
        if request.url.path.endswith("/sync"):
            return httpx.Response(desk.sync_status, json={} if desk.sync_status == 200 else {"message": "no such app"})
        return httpx.Response(200, json={"spec": {"source": {"targetRevision": "main"}}})

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        "httpx.AsyncClient",
        lambda **kwargs: client_type(**{**kwargs, "transport": httpx.MockTransport(receive)}),
    )
    agent = DevOpsAgent()
    agent.incident_store = IncidentStore(storage)
    desk.shell = AsyncMock(return_value={"success": False, "returncode": 127, "stdout": "", "stderr": "not found"})
    monkeypatch.setattr(agent.executor, "_exec", desk.shell)
    monkeypatch.setattr(server, "agent", agent)
    monkeypatch.setattr(server, "incident_store", agent.incident_store)
    monkeypatch.setattr(server, "escalation_service", MagicMock(enabled=False, channels=[]))
    client = TestClient(server.app)

    def ask(request_):
        """Returns the value of the message's buttons, or None when it has none."""
        tool, inputs = request_
        result = asyncio.run(agent.execute_tool(tool, inputs, {"org_id": "default", "incident_id": "INC-1"}))
        assert result.get("requires_approval") is True, result
        assert desk.calls == []
        actions = [block for block in desk.posts[-1]["blocks"] if block["type"] == "actions"]
        return actions[0]["elements"][0]["value"] if actions else None

    desk.ask = ask
    desk.approve = lambda value: post_action(client, "approve_action", value).json()["text"]
    desk.reject = lambda value: post_action(client, "reject_action", value).json()["text"]
    return desk


def text_of(post):
    return "\n".join(
        block["text"]["text"] for block in post["blocks"] if block["type"] == "section"
    )


def outcomes(desk):
    keys = [key for key in desk.storage.list_keys("default/logs") if "/approved-action-" in key]
    return [desk.storage.get_json(key) for key in keys]


@pytest.mark.parametrize("request_, shown, last_call", [
    (SYNC, "ArgoCD sync of web, prune: False", {"prune": False, "dryRun": False}),
    (PRUNE, "ArgoCD sync of web, prune: True", {"prune": True, "dryRun": False}),
    (ROLLBACK, "ArgoCD rollback of web to revision abc1234def", {"prune": False, "dryRun": False}),
], ids=["sync", "prune", "rollback"])
def test_approving_runs_the_operation_once_through_argocd(desk, request_, shown, last_call):
    value = desk.ask(request_)
    assert shown in text_of(desk.posts[-1])

    assert shown in desk.approve(value)

    method, path, body = desk.calls[-1]
    assert (method, path) == ("POST", "/api/v1/applications/web/sync")
    assert {name: body[name] for name in last_call} == last_call
    puts = [body["spec"]["source"]["targetRevision"] for method, _, body in desk.calls if method == "PUT"]
    assert puts == (["abc1234def"] if request_ is ROLLBACK else [])
    assert "✅ Approved action executed" in text_of(desk.posts[-1])
    [record] = outcomes(desk)
    assert record["outcome"] == "succeeded" and shown in record["command"]

    done = len(desk.calls)
    desk.approve(value)
    assert len(desk.calls) == done
    desk.shell.assert_not_awaited()


@REQUESTS
def test_a_refused_operation_tells_the_channel_why(desk, request_):
    value = desk.ask(request_)
    desk.sync_status = 403
    desk.approve(value)
    text = text_of(desk.posts[-1])
    assert "❌ Approved action failed" in text and "Sync failed: 403" in text and "no such app" in text
    [record] = outcomes(desk)
    assert record["outcome"] == "failed" and "Sync failed: 403" in record["stderr"]


@REQUESTS
def test_a_rejected_operation_never_runs(desk, request_):
    value = desk.ask(request_)
    assert "did not stop it" not in desk.reject(value)
    assert "rejected this request" in desk.approve(value)
    assert desk.calls == []
    desk.shell.assert_not_awaited()


@REQUESTS
def test_an_emergency_stop_keeps_the_approval(desk, monkeypatch, request_):
    value = desk.ask(request_)
    monkeypatch.setenv("AGENT_EMERGENCY_STOP", "true")
    desk.approve(value)
    assert desk.calls == [] and "Emergency stop active" in text_of(desk.posts[-1])
    monkeypatch.delenv("AGENT_EMERGENCY_STOP")
    desk.approve(value)
    assert desk.calls != []


@pytest.mark.parametrize("name", ["web`id`", "gh" + "p_" + "abcdefghijklmnopqrst", "w" * 3000])
def test_an_operation_that_cannot_be_read_whole_has_no_buttons(desk, name):
    assert desk.ask(("sync_argocd_app", {"app_name": name, "dry_run": False})) is None


@pytest.mark.asyncio
async def test_the_shell_never_gets_an_operation(desk):
    notifier = AsyncMock()
    await ArgoCDTools().sync_application("web", dry_run=False, notifier=notifier)
    reference = notifier.send_message.await_args.kwargs["approval_command"]
    assert (await server.agent.executor.run(reference))["blocked"] is True
    desk.shell.assert_not_awaited()


def test_a_failed_shell_command_tells_the_channel_why(desk):
    from tests.test_slack_approvers import approval_value

    desk.approve(approval_value("default", "helm rollback web 3"))
    assert "Result: not found" in text_of(desk.posts[-1])
