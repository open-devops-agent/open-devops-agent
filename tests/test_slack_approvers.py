"""Only allowlisted Slack users can approve actions, and every decision is recorded (#117)."""
import base64
import contextlib
import hashlib
import hmac
import json
import os
import time
from unittest.mock import ANY, AsyncMock, MagicMock
from urllib.parse import urlencode

os.environ.setdefault("ANTHROPIC_API_KEY", "dummy-test-key")

import httpx
import pytest
from fastapi.testclient import TestClient

from api import server
from tools.notify import SlackNotifier
from services.org_config import OrgConfig
from storage.memory_storage import MemoryStorage

SIGNING_SECRET = "test-slack-signing-secret"
COMMAND = "kubectl rollout undo deployment/api -n default"


def approval_value(org_id="org-a", command=COMMAND):
    return json.dumps(
        {"org_id": org_id, "incident_id": "INC-1", "command": base64.b64encode(command.encode()).decode()}
    )


def rejection_value(org_id="org-a", incident_id="INC-1", command=COMMAND):
    return json.dumps(
        {
            "org_id": org_id,
            "incident_id": incident_id,
            "command": base64.b64encode(command.encode()).decode() if command else "",
        }
    )


def post_action(client, action_id, value, user_id="U_ALICE", user_name="alice", **fields):
    body = urlencode(
        {
            "payload": json.dumps(
                {
                    "user": {"id": user_id, "username": user_name},
                    "actions": [{"action_id": action_id, "value": value}],
                    **fields,
                }
            )
        }
    ).encode()
    timestamp = str(int(time.time()))
    digest = hmac.new(
        SIGNING_SECRET.encode(), b"v0:" + timestamp.encode() + b":" + body, hashlib.sha256
    ).hexdigest()
    return client.post(
        "/slack/action",
        content=body,
        headers={"X-Slack-Request-Timestamp": timestamp, "X-Slack-Signature": f"v0={digest}"},
    )


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", SIGNING_SECRET)
    monkeypatch.delenv("SLACK_APPROVER_IDS", raising=False)
    config = OrgConfig(storage=MemoryStorage())
    monkeypatch.setattr("services.org_context.OrgConfig", lambda: config)
    execute = AsyncMock()
    monkeypatch.setattr(server, "agent", MagicMock(execute_approved_action=execute))
    store = MagicMock()
    monkeypatch.setattr(server, "incident_store", store)
    client = TestClient(server.app)
    return client, execute, store, config


def decisions(store):
    return [call.args[3] for call in store.save_log.call_args_list]


class TestWithoutAllowlist:
    def test_any_user_can_approve_and_is_recorded(self, env):
        client, execute, store, _ = env
        response = post_action(client, "approve_action", approval_value(), user_id="U_ANYONE")

        assert response.status_code == 200
        assert response.json()["text"].startswith("✅ Approved by <@U_ANYONE>")
        execute.assert_awaited_once_with(
            "INC-1", COMMAND, org_id="org-a", approved_by={"slack_user_id": ANY, "slack_user_name": ANY}
        )
        [record] = decisions(store)
        assert record["decision"] == "approved"
        assert record["slack_user_id"] == "U_ANYONE"
        assert record["command"] == COMMAND
        assert store.save_log.call_args.args[0] == "org-a"


class TestGlobalAllowlist:
    def test_listed_user_approves(self, env, monkeypatch):
        client, execute, store, _ = env
        monkeypatch.setenv("SLACK_APPROVER_IDS", "U_BOB, U_ALICE")
        response = post_action(client, "approve_action", approval_value(), user_id="U_ALICE")

        assert response.json()["text"].startswith("✅ Approved by <@U_ALICE>")
        execute.assert_awaited_once()
        assert decisions(store)[0]["decision"] == "approved"

    def test_unlisted_user_is_refused_and_nothing_runs(self, env, monkeypatch):
        client, execute, store, _ = env
        monkeypatch.setenv("SLACK_APPROVER_IDS", "U_BOB")
        response = post_action(client, "approve_action", approval_value(), user_id="U_MALLORY", user_name="mallory")

        assert response.status_code == 200
        body = response.json()
        assert body["response_type"] == "ephemeral"
        assert body["replace_original"] is False
        assert "not an approver" in body["text"]
        execute.assert_not_awaited()
        [record] = decisions(store)
        assert record["decision"] == "denied"
        assert record["slack_user_id"] == "U_MALLORY"
        assert record["slack_user_name"] == "mallory"

    def test_missing_user_is_refused(self, env, monkeypatch):
        client, execute, _, _ = env
        monkeypatch.setenv("SLACK_APPROVER_IDS", "U_BOB")
        response = post_action(client, "approve_action", approval_value(), user_id="")
        assert "not an approver" in response.json()["text"]
        execute.assert_not_awaited()


class TestPerOrgAllowlist:
    def test_org_config_overrides_global(self, env, monkeypatch):
        client, execute, _, config = env
        monkeypatch.setenv("SLACK_APPROVER_IDS", "U_GLOBAL")
        config.save("org-a", {"SLACK_APPROVER_IDS": "U_ACME_LEAD"})

        refused = post_action(client, "approve_action", approval_value("org-a"), user_id="U_GLOBAL")
        assert "not an approver" in refused.json()["text"]
        execute.assert_not_awaited()

        approved = post_action(client, "approve_action", approval_value("org-a"), user_id="U_ACME_LEAD")
        assert approved.json()["text"].startswith("✅ Approved by <@U_ACME_LEAD>")
        execute.assert_awaited_once()

    def test_other_org_uses_global_list(self, env, monkeypatch):
        client, execute, _, config = env
        monkeypatch.setenv("SLACK_APPROVER_IDS", "U_GLOBAL")
        config.save("org-a", {"SLACK_APPROVER_IDS": "U_ACME_LEAD"})
        response = post_action(client, "approve_action", approval_value("org-b"), user_id="U_GLOBAL")
        assert response.json()["text"].startswith("✅ Approved")
        execute.assert_awaited_once_with(
            "INC-1", COMMAND, org_id="org-b", approved_by={"slack_user_id": ANY, "slack_user_name": ANY}
        )

    def test_approver_ids_is_a_storable_org_key(self):
        config = OrgConfig(storage=MemoryStorage())
        config.save("org-a", {"SLACK_APPROVER_IDS": "U1,U2"})
        assert config.get("org-a") == {"SLACK_APPROVER_IDS": "U1,U2"}


def test_reject_is_recorded_with_the_actor(env):
    client, execute, store, _ = env
    response = post_action(client, "reject_action", rejection_value(), user_id="U_CAROL")
    assert response.json()["text"].startswith("❌ Rejected by <@U_CAROL>")
    execute.assert_not_awaited()
    assert decisions(store)[0]["decision"] == "rejected"


def test_record_failure_does_not_block_approval(env, monkeypatch):
    client, execute, store, _ = env
    store.save_log.side_effect = RuntimeError("storage down")
    response = post_action(client, "approve_action", approval_value())
    assert response.status_code == 200
    execute.assert_awaited_once()


def test_invalid_signature_still_rejected_before_anything(env):
    client, execute, store, _ = env
    response = client.post(
        "/slack/action",
        content=b"payload=%7B%7D",
        headers={"X-Slack-Request-Timestamp": str(int(time.time())), "X-Slack-Signature": "v0=" + "0" * 64},
    )
    assert response.status_code == 401
    execute.assert_not_awaited()
    store.save_log.assert_not_called()


@contextlib.asynccontextmanager
async def _plain_credentials(org_id, agent, escalation_service=None):
    """Stand-in for the org credential overlay, which is not what these tests cover."""
    yield {}


class TestRejectIdentity:
    """#192 - a rejection belongs to the org and incident on the button, not the server."""

    def test_reject_records_the_org_and_incident_from_the_button(self, env):
        client, execute, store, _ = env
        response = post_action(
            client,
            "reject_action",
            rejection_value(org_id="org-b", incident_id="INC-9"),
            user_id="U_DAVE",
            user_name="dave",
        )

        assert response.status_code == 200
        assert response.json()["text"].startswith("❌ Rejected by <@U_DAVE>")
        assert store.save_log.call_args.args[0] == "org-b"
        assert store.save_log.call_args.args[1] == "INC-9"
        [record] = decisions(store)
        assert record["decision"] == "rejected"
        assert record["org_id"] == "org-b"
        assert record["incident_id"] == "INC-9"
        assert record["command"] == COMMAND
        execute.assert_not_awaited()

    def test_old_reject_button_without_context_is_refused(self, env):
        client, execute, store, _ = env
        response = post_action(client, "reject_action", "reject", user_id="U_DAVE")

        assert response.status_code == 400
        assert "request a new approval" in response.json()["detail"]
        store.save_log.assert_not_called()
        execute.assert_not_awaited()

    def test_unlisted_user_cannot_reject(self, env, monkeypatch):
        client, execute, store, _ = env
        monkeypatch.setenv("SLACK_APPROVER_IDS", "U_BOB")
        response = post_action(
            client, "reject_action", rejection_value(), user_id="U_MALLORY"
        )

        body = response.json()
        assert body["response_type"] == "ephemeral"
        assert "not an approver" in body["text"]
        assert store.save_log.call_args.args[0] == "org-a"
        assert decisions(store)[0]["decision"] == "denied"
        execute.assert_not_awaited()

    def test_reject_pages_oncall(self, env, monkeypatch):
        client, execute, _, _ = env
        escalate = AsyncMock()
        monkeypatch.setattr(
            server,
            "escalation_service",
            MagicMock(enabled=True, channels=["slack"], escalate=escalate),
        )
        monkeypatch.setattr(server, "org_agent_credentials", _plain_credentials)

        response = post_action(
            client,
            "reject_action",
            rejection_value(),
            user_id="U_DAVE",
            user_name="dave",
        )

        assert "Escalating INC-1" in response.json()["text"]
        escalate.assert_awaited_once()
        decision, incident_id, org_id = escalate.await_args.args
        assert decision.should_escalate is True
        assert decision.reasons == ["approval_rejected"]
        assert decision.priority == "high"
        assert incident_id == "INC-1"
        assert org_id == "org-a"
        assert "dave" in decision.summary
        assert COMMAND in decision.description
        execute.assert_not_awaited()

    def test_reject_does_not_promise_a_page_without_a_channel(self, env, monkeypatch):
        client, _, _, _ = env
        escalate = AsyncMock()
        monkeypatch.setattr(
            server,
            "escalation_service",
            MagicMock(enabled=False, channels=[], escalate=escalate),
        )

        response = post_action(
            client,
            "reject_action",
            rejection_value(),
            user_id="U_DAVE",
            user_name="dave",
        )

        text = response.json()["text"]
        assert "no escalation channel is configured" in text
        assert "Escalating" not in text
        escalate.assert_not_awaited()

    def test_a_broken_page_does_not_undo_the_rejection(self, env, monkeypatch):
        """The record stands even when every notifier is down."""
        client, execute, store, _ = env
        escalate = AsyncMock(side_effect=RuntimeError("slack is down"))
        monkeypatch.setattr(
            server,
            "escalation_service",
            MagicMock(enabled=True, channels=["slack"], escalate=escalate),
        )
        monkeypatch.setattr(server, "org_agent_credentials", _plain_credentials)

        response = post_action(
            client, "reject_action", rejection_value(), user_id="U_DAVE", user_name="dave"
        )

        assert response.status_code == 200
        escalate.assert_awaited_once()
        assert decisions(store)[0]["decision"] == "rejected"


@pytest.mark.asyncio
async def test_the_reject_button_carries_the_same_envelope_as_approve(monkeypatch):
    """The server can only file a rejection under the right tenant if the button names it."""
    requests = []

    def receive(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200)

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        "tools.notify.httpx.AsyncClient",
        lambda **kwargs: client_type(transport=httpx.MockTransport(receive), **kwargs),
    )
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://slack.example/webhook")

    await SlackNotifier().send_approval_request(
        "Roll back the deployment", COMMAND, "ZW5jb2RlZA=="
    )

    elements = {
        element["action_id"]: element
        for block in requests[0]["blocks"]
        if block["type"] == "actions"
        for element in block["elements"]
    }
    approve = json.loads(elements["approve_action"]["value"])
    reject = json.loads(elements["reject_action"]["value"])

    assert reject["org_id"] == approve["org_id"]
    assert reject["incident_id"] == approve["incident_id"]
    assert reject["command"] == approve["command"]
    assert base64.b64decode(reject["command"]).decode() == COMMAND


async def _posted_buttons(monkeypatch, **kwargs):
    """Send one approval request and return its action buttons by action_id."""
    requests = []

    def receive(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200)

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        "tools.notify.httpx.AsyncClient",
        lambda **kwargs: client_type(transport=httpx.MockTransport(receive), **kwargs),
    )
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://slack.example/webhook")

    await SlackNotifier().send_approval_request(
        "Roll back the deployment", COMMAND, "ZW5jb2RlZA==", **kwargs
    )

    return {
        element["action_id"]: json.loads(element["value"])
        for block in requests[0]["blocks"]
        if block["type"] == "actions"
        for element in block["elements"]
    }


@pytest.mark.asyncio
async def test_the_buttons_carry_the_incident_the_caller_knows(monkeypatch):
    """#250 - a button that always says PENDING can only be filed against nothing."""
    buttons = await _posted_buttons(monkeypatch, incident_id="INC-42")

    assert buttons["approve_action"]["incident_id"] == "INC-42"
    assert buttons["reject_action"]["incident_id"] == "INC-42"


@pytest.mark.asyncio
async def test_a_caller_without_an_incident_says_pending_rather_than_inventing_one(monkeypatch):
    """The placeholder survives only where the id genuinely is not known."""
    buttons = await _posted_buttons(monkeypatch)

    assert buttons["approve_action"]["incident_id"] == "PENDING"
    assert buttons["reject_action"]["incident_id"] == "PENDING"


def test_a_rejected_command_is_scrubbed_before_it_is_paged(env, monkeypatch):
    """#250 - the description reaches PagerDuty, Jira and email, so secrets go first."""
    client, execute, _, _ = env
    escalate = AsyncMock()
    monkeypatch.setattr(
        server,
        "escalation_service",
        MagicMock(enabled=True, channels=["slack"], escalate=escalate),
    )
    monkeypatch.setattr(server, "org_agent_credentials", _plain_credentials)
    secret = "mysql -u root --password=hunter2 -h db"

    post_action(
        client,
        "reject_action",
        rejection_value(command=secret),
        user_id="U_DAVE",
        user_name="dave",
    )

    escalate.assert_awaited_once()
    decision, _, _ = escalate.await_args.args
    assert "hunter2" not in decision.description
    assert "[REDACTED_CREDENTIAL]" in decision.description
    assert "mysql -u root" in decision.description
    execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_agent_hands_the_incident_to_the_notifier():
    """#250 - the id the loop knows has to reach the notification, not stop at the tool."""
    from agent.core import DevOpsAgent

    class _Stub:
        def __init__(self):
            self.notifier = AsyncMock()
            self.notifier.send_message.return_value = True

    stub = _Stub()
    result = await DevOpsAgent._execute_tool(
        stub,
        "notify_slack",
        {
            "message": "Roll back the deployment",
            "requires_approval": True,
            "approval_command": COMMAND,
        },
        {},
        incident_id="INC-7",
    )

    assert result == {"sent": True}
    assert stub.notifier.send_message.await_args.kwargs["incident_id"] == "INC-7"

@pytest.mark.asyncio
async def test_a_command_with_a_secret_is_scrubbed_and_gets_no_buttons(monkeypatch):
    """#250 - a secret in the approved command must not be echoed to the channel.

    GHSA-6ghq-cqfg-6mf3 - nor can it be approved there: the approver would be
    approving text they cannot read, and the button value would carry the secret.
    """
    requests = []

    def receive(request):
        requests.append(request.content.decode())
        return httpx.Response(200)

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        "tools.notify.httpx.AsyncClient",
        lambda **kwargs: client_type(transport=httpx.MockTransport(receive), **kwargs),
    )
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://slack.example/webhook")
    secret = "mysql -u root --password=hunter2 -h db"

    await SlackNotifier().send_approval_request(
        "Inspect the database", secret, base64.b64encode(secret.encode()).decode()
    )

    assert "hunter2" not in requests[0]
    assert "[REDACTED_CREDENTIAL]" in requests[0]
    assert base64.b64encode(secret.encode()).decode() not in requests[0]
    payload = json.loads(requests[0])
    assert [block for block in payload["blocks"] if block["type"] == "actions"] == []