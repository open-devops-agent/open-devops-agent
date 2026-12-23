"""Replies to Approve/Reject clicks reach Slack through response_url, with untrusted text escaped."""
import hashlib
import hmac
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import urlencode

import httpx
import pytest
from fastapi.testclient import TestClient
from structlog.testing import capture_logs

from api import server
from tests.test_approval_ttl import expired_reference
from tests.test_slack_approvers import (
    COMMAND,
    SIGNING_SECRET,
    _plain_credentials,
    approval_value,
    decisions,
    env,
    rejection_value,
)

RESPONSE_URL = "https://hooks.slack.com/actions/T0CLICK/1/reply"
HOSTILE_COMMAND = """echo ` <!channel> <https://example.com|label> "a" 'b'"""
SHOWN_COMMAND = """echo \uff40 &lt;!channel&gt; &lt;https://example.com|label&gt; "a" 'b'"""

APPROVE = ("approve_action", approval_value())
REJECT = ("reject_action", rejection_value())
EXPIRED = ("approve_action", approval_value(command=expired_reference()))
FULL_REPLY = {"response_type", "replace_original", "text"}
# (action_id, button value), approvers, response_type, keys of the HTTP body, text
REPLIES = [
    (APPROVE, "", "in_channel", {"text"}, "✅ Approved by <@U_ALICE>"),
    (REJECT, "", "in_channel", {"text"}, "❌ Rejected by <@U_ALICE>"),
    (APPROVE, "U_BOB", "ephemeral", FULL_REPLY, "nothing was run"),
    (REJECT, "U_BOB", "ephemeral", FULL_REPLY, "nothing was escalated"),
    (EXPIRED, "", "ephemeral", FULL_REPLY, "expired at"),
    (("other_action", ""), "", "ephemeral", {"text"}, "Unknown action"),
]
REPLY_IDS = ["approved", "rejected", "approve-denied", "reject-denied", "expired", "unknown"]
BOTH_BUTTONS = pytest.mark.parametrize("button", [APPROVE, REJECT], ids=["approve", "reject"])


def click(client, action_id, value, signing_secret=SIGNING_SECRET, **payload):
    body = urlencode(
        {
            "payload": json.dumps(
                {
                    "user": {"id": "U_ALICE", "username": "alice"},
                    "actions": [{"action_id": action_id, "value": value}],
                    **payload,
                }
            )
        }
    ).encode()
    timestamp = str(int(time.time()))
    digest = hmac.new(
        signing_secret.encode(), b"v0:" + timestamp.encode() + b":" + body, hashlib.sha256
    ).hexdigest()
    return client.post(
        "/slack/action",
        content=body,
        headers={"X-Slack-Request-Timestamp": timestamp, "X-Slack-Signature": f"v0={digest}"},
    )


@pytest.fixture
def slack(monkeypatch):
    """Record every outgoing request; ``answer`` decides what the sender gets back."""
    fake = SimpleNamespace(requests=[], answer=lambda request: httpx.Response(200))

    def receive(request):
        fake.requests.append(request)
        return fake.answer(request)

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        "httpx.AsyncClient",
        lambda **kwargs: client_type(transport=httpx.MockTransport(receive), **kwargs),
    )
    return fake


@pytest.fixture
def escalate(monkeypatch):
    page = AsyncMock()
    monkeypatch.setattr(
        server, "escalation_service", MagicMock(enabled=True, channels=["slack"], escalate=page)
    )
    monkeypatch.setattr(server, "org_agent_credentials", _plain_credentials)
    return page


def posted(slack):
    [request] = slack.requests
    assert request.method == "POST"
    return json.loads(request.content)


def test_the_reply_is_posted_to_the_response_url(env, slack):
    client, _, _, _ = env
    response = click(client, *APPROVE, response_url=RESPONSE_URL)

    assert [(request.method, str(request.url)) for request in slack.requests] == [("POST", RESPONSE_URL)]
    assert posted(slack) == {
        "response_type": "in_channel",
        "replace_original": False,
        "text": f"✅ Approved by <@U_ALICE>. Executing: `{COMMAND}`",
    }
    assert response.status_code == 200
    assert response.content == b""
    limits = slack.requests[0].extensions["timeout"]
    assert all(limit and limit <= 10 for limit in limits.values()), limits


def test_the_command_cannot_add_slack_markup(env, slack):
    client, execute, store, _ = env
    response = click(client, "approve_action", approval_value(command=HOSTILE_COMMAND))

    assert response.json() == {"text": f"✅ Approved by <@U_ALICE>. Executing: `{SHOWN_COMMAND}`"}
    assert execute.await_args.args == ("INC-1", HOSTILE_COMMAND)
    assert decisions(store)[0]["command"] == HOSTILE_COMMAND


@pytest.mark.parametrize("button, approvers, response_type, body_keys, text", REPLIES, ids=REPLY_IDS)
def test_every_reply_is_posted_or_returned(
    env, slack, monkeypatch, button, approvers, response_type, body_keys, text
):
    client, _, _, _ = env
    monkeypatch.setenv("SLACK_APPROVER_IDS", approvers)

    in_body = click(client, *button)
    assert in_body.status_code == 200
    assert set(in_body.json()) == body_keys
    assert text in in_body.json()["text"]
    assert slack.requests == []

    response = click(client, *button, response_url=RESPONSE_URL)
    assert (response.status_code, response.content) == (200, b"")
    assert posted(slack) == {
        "response_type": response_type,
        "replace_original": False,
        "text": in_body.json()["text"],
    }


@pytest.mark.parametrize(
    "url",
    [
        RESPONSE_URL,
        "https://hooks.slack-gov.com/actions/T0CLICK/1/reply",
        "https://hooks.slack.com:443/actions/T0CLICK",
    ],
)
def test_slack_hosts_are_accepted(env, slack, url):
    client, _, _, _ = env
    assert click(client, *APPROVE, response_url=url).content == b""
    [request] = slack.requests
    assert request.url == httpx.URL(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://hooks.slack.com.evil.example/T0CLICK",
        "https://evil.example/hooks.slack.com/T0CLICK",
        "https://evil.example/T0CLICK?hooks.slack.com",
        "https://evil.example\\@hooks.slack.com/T0CLICK",
        "https://hooks.slack.com@evil.example/T0CLICK",
        "https://someone@hooks.slack.com/T0CLICK",
        "https://sub.hooks.slack.com/T0CLICK",
        "https://hooks.slack.com./T0CLICK",
        "http://hooks.slack.com/T0CLICK",
        "https://hooks.slack.com:8443/T0CLICK",
        "https://hooks.slack.com:port/T0CLICK",
        "https://xn--/T0CLICK",
        "https://hooks.slack.com/T0CLICK\n",
        "https://hooks.slack.com/T0CLICK\ud800",
        "//hooks.slack.com/T0CLICK",
        "",
        7,
        [RESPONSE_URL],
        {"url": RESPONSE_URL},
    ],
)
def test_any_other_url_is_refused(env, slack, url):
    client, execute, _, _ = env
    with capture_logs() as logs:
        response = click(client, *APPROVE, response_url=url)

    assert response.json() == {"text": f"✅ Approved by <@U_ALICE>. Executing: `{COMMAND}`"}
    assert slack.requests == []
    assert [entry["event"] for entry in logs].count("slack_response_url_refused") == 1
    assert "T0CLICK" not in repr(logs)
    execute.assert_awaited_once()


@BOTH_BUTTONS
def test_the_answer_and_the_reply_come_before_the_work(env, slack, escalate, button):
    _, execute, _, _ = env
    events = []

    def answer(request):
        events.append("reply posted")
        return httpx.Response(200)

    slack.answer = answer
    for work in (execute, escalate):
        work.side_effect = lambda *args, **kwargs: events.append("work")

    async def observed(scope, receive, send):
        async def noted(message):
            if message["type"] == "http.response.start":
                events.append("answered")
            await send(message)

        await server.app(scope, receive, noted)

    click(TestClient(observed), *button, response_url=RESPONSE_URL)
    assert events == ["answered", "reply posted", "work"]


def unreachable(request):
    raise httpx.ConnectError(f"cannot reach {request.url}", request=request)


def silent(request):
    raise httpx.ReadTimeout(f"no answer from {request.url}", request=request)


@BOTH_BUTTONS
@pytest.mark.parametrize(
    "answer",
    [
        unreachable,
        silent,
        lambda request: httpx.Response(500),
        lambda request: httpx.Response(302, headers={"Location": "https://evil.example/T0CLICK"}),
    ],
    ids=["unreachable", "silent", "error", "redirect"],
)
def test_an_undelivered_reply_does_not_stop_the_work(env, slack, escalate, button, answer):
    _, execute, _, _ = env
    client = TestClient(server.app, raise_server_exceptions=False)
    slack.answer = answer
    with capture_logs() as logs:
        response = click(client, *button, response_url=RESPONSE_URL)

    assert (response.status_code, response.content) == (200, b"")
    assert len(slack.requests) == 1
    assert execute.await_count + escalate.await_count == 1
    assert [entry["event"] for entry in logs].count("slack_reply_failed") == 1
    assert "T0CLICK" not in repr(logs)


@pytest.mark.parametrize(
    "command, shown",
    [
        (f"mysql --password={'x' * 12} -h db", "mysql --[REDACTED_CREDENTIAL] -h db"),
        ("curl -H Cookie: a=1&tail=visible localhost", "curl -H [REDACTED_HEADER] localhost"),
    ],
    ids=["password", "ampersand"],
)
def test_a_secret_in_an_old_button_is_not_posted(env, slack, command, shown):
    client, execute, _, _ = env
    click(client, "approve_action", approval_value(command=command), response_url=RESPONSE_URL)

    assert posted(slack)["text"] == f"✅ Approved by <@U_ALICE>. Executing: `{shown}`"
    assert execute.await_args.args == ("INC-1", command)


@pytest.mark.parametrize("on_call", [True, False])
def test_ids_cannot_add_slack_markup(env, slack, escalate, on_call):
    client, _, store, _ = env
    server.escalation_service.enabled = on_call
    incident_id, org_id = "INC-` <!here>", "a&b <@U_EVE>"
    value = rejection_value(org_id=org_id, incident_id=incident_id)
    click(client, "reject_action", value, response_url=RESPONSE_URL)

    text = posted(slack)["text"]
    assert text.startswith("❌ Rejected by <@U_ALICE>. ")
    assert "INC-\uff40 &lt;!here&gt; of a&amp;b &lt;@U_EVE&gt;" in text
    assert store.save_log.call_args.args[:2] == (org_id, incident_id)
    assert decisions(store)[0]["org_id"] == org_id
    assert [call.args[1:] for call in escalate.await_args_list] == [(incident_id, org_id)] * on_call


@pytest.mark.parametrize(
    "action_id, signing_secret, status",
    [
        ("approve_action", SIGNING_SECRET, 400),
        ("reject_action", SIGNING_SECRET, 400),
        ("approve_action", "another-app", 401),
    ],
)
def test_a_refused_request_posts_nothing(env, slack, action_id, signing_secret, status):
    client, _, _, _ = env
    response = click(client, action_id, "no context", signing_secret=signing_secret, response_url=RESPONSE_URL)

    assert response.status_code == status
    assert response.json()["detail"]
    assert slack.requests == []
