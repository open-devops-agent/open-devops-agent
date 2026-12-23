"""Untrusted text in the replies to Approve/Reject clicks is escaped."""
import hashlib
import hmac
import json
import time
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import urlencode

import pytest

from api import server
from tests.test_slack_approvers import (
    SIGNING_SECRET,
    _plain_credentials,
    approval_value,
    decisions,
    env,
    rejection_value,
)

HOSTILE_COMMAND = """echo ` <!channel> <https://example.com|label> "a" 'b'"""
SHOWN_COMMAND = """echo \uff40 &lt;!channel&gt; &lt;https://example.com|label&gt; "a" 'b'"""


def click(client, action_id, value):
    body = urlencode(
        {
            "payload": json.dumps(
                {
                    "user": {"id": "U_ALICE", "username": "alice"},
                    "actions": [{"action_id": action_id, "value": value}],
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
def escalate(monkeypatch):
    page = AsyncMock()
    monkeypatch.setattr(
        server, "escalation_service", MagicMock(enabled=True, channels=["slack"], escalate=page)
    )
    monkeypatch.setattr(server, "org_agent_credentials", _plain_credentials)
    return page


def test_the_command_cannot_add_slack_markup(env):
    client, execute, store, _ = env
    response = click(client, "approve_action", approval_value(command=HOSTILE_COMMAND))

    assert response.json() == {"text": f"✅ Approved by <@U_ALICE>. Executing: `{SHOWN_COMMAND}`"}
    assert execute.await_args.args == ("INC-1", HOSTILE_COMMAND)
    assert decisions(store)[0]["command"] == HOSTILE_COMMAND


@pytest.mark.parametrize(
    "command, shown",
    [
        (f"mysql --password={'x' * 12} -h db", "mysql --[REDACTED_CREDENTIAL] -h db"),
        ("curl -H Cookie: a=1&tail=visible localhost", "curl -H [REDACTED_HEADER] localhost"),
    ],
    ids=["password", "ampersand"],
)
def test_a_secret_in_an_old_button_is_not_shown(env, command, shown):
    client, execute, _, _ = env
    response = click(client, "approve_action", approval_value(command=command))

    assert response.json()["text"] == f"✅ Approved by <@U_ALICE>. Executing: `{shown}`"
    assert execute.await_args.args == ("INC-1", command)


@pytest.mark.parametrize("on_call", [True, False])
def test_ids_cannot_add_slack_markup(env, escalate, on_call):
    client, _, store, _ = env
    server.escalation_service.enabled = on_call
    incident_id, org_id = "INC-` <!here>", "a&b <@U_EVE>"
    value = rejection_value(org_id=org_id, incident_id=incident_id)
    response = click(client, "reject_action", value)

    text = response.json()["text"]
    assert text.startswith("❌ Rejected by <@U_ALICE>. ")
    assert "INC-\uff40 &lt;!here&gt; of a&amp;b &lt;@U_EVE&gt;" in text
    assert store.save_log.call_args.args[:2] == (org_id, incident_id)
    assert decisions(store)[0]["org_id"] == org_id
    assert [call.args[1:] for call in escalate.await_args_list] == [(incident_id, org_id)] * on_call
