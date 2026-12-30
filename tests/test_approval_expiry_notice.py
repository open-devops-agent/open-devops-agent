import json
import time
from unittest.mock import ANY, AsyncMock

import httpx
import pytest
from structlog.testing import capture_logs

from api import server
from services.approval_store import (
    ApprovalExpiryNotices,
    CommandApprovalStore,
    format_duration,
    notice_summary,
    reference_expiry,
)
from services.org_context import org_credentials
from storage.memory_storage import MemoryStorage
from tests.test_slack_approvers import approval_value, decisions, env, post_action
from tests.test_slack_click_replies import slack as answering_slack
from tools.notify import SlackNotifier


@pytest.fixture
def storage(monkeypatch):
    shared = MemoryStorage()
    monkeypatch.setattr("storage.factory.get_storage", lambda: shared)
    monkeypatch.delenv("APPROVAL_TTL_SECONDS", raising=False)
    return shared


@pytest.fixture
def slack(monkeypatch):
    requests = []

    def receive(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200)

    transport = httpx.MockTransport(receive)
    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        "tools.notify.httpx.AsyncClient",
        lambda **kwargs: client_type(transport=transport, **kwargs),
    )
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://slack.example/webhook")
    return requests


def context_texts(payload):
    return [
        element["text"]
        for block in payload["blocks"]
        if block["type"] == "context"
        for element in block["elements"]
    ]


@pytest.mark.parametrize(
    "seconds, expected",
    [(0, "0m"), (59, "0m"), (600, "10m"), (3600, "1h"), (13200, "3h 40m"), (-5, "0m")],
)
def test_format_duration(seconds, expected):
    assert format_duration(seconds) == expected


def test_notice_summary_drops_the_command_and_is_bounded():
    assert notice_summary("*Action requires approval:*\nRollback api\n\n```kubectl undo```") == (
        "*Action requires approval:*\nRollback api"
    )
    assert len(notice_summary("x" * 1000)) == 300


@pytest.mark.asyncio
async def test_approval_message_shows_expiry_and_is_tracked(storage, slack):
    with org_credentials("org-a"):
        reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api")
        await SlackNotifier().send_approval_request("Rollback `api`", reference, "")
        assert ApprovalExpiryNotices().requested_at(reference) is not None

    [payload] = slack
    [text] = context_texts(payload)
    assert "Expires at" in text and "UTC" in text and "(in 1h)" in text
    keys = storage.list_keys("org-a/approval_expiry")
    assert len(keys) == 1
    record = storage.get_json(keys[0])
    assert record["expires_at"] == reference_expiry(reference)
    assert "Rollback `api`" in record["summary"]
    assert "kubectl" not in record["summary"]


@pytest.mark.asyncio
async def test_plain_command_approval_has_no_expiry_line_and_no_record(storage, slack):
    await SlackNotifier().send_approval_request("Helm rollback", "helm rollback api 3", "")
    assert context_texts(slack[0]) == []
    assert storage.list_keys("") == []


@pytest.mark.asyncio
async def test_unposted_approval_is_not_tracked(storage, monkeypatch):
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api")
    await SlackNotifier().send_approval_request("Rollback `api`", reference, "")
    assert storage.list_keys("default/approval_expiry") == []


def failed_posts(logs):
    return [entry for entry in logs if entry["event"] == "Slack notification failed"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 404, 500, 302])
@pytest.mark.parametrize("approval", [True, False], ids=["approval", "plain message"])
async def test_a_refused_post_is_logged_and_not_tracked(storage, answering_slack, monkeypatch, approval, status):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://slack.example/T0HOOK")
    answering_slack.answer = lambda request: httpx.Response(
        status, headers={"Location": "https://evil.example/T0HOOK"}, text=f"refused {request.url}"
    )
    reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api")
    with capture_logs() as logs:
        if approval:
            assert await SlackNotifier().send_approval_request("Rollback `api`", reference, "") is False
        else:
            assert await SlackNotifier().send_message("Rolled back") is False

    assert len(answering_slack.requests) == 1
    assert failed_posts(logs) == [
        {"event": "Slack notification failed", "log_level": "error", "status_code": status}
    ]
    assert "T0HOOK" not in repr(logs)
    assert storage.list_keys("default/approval_expiry") == []


@pytest.mark.asyncio
async def test_an_accepted_post_logs_no_failure_and_is_tracked(storage, slack):
    reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api")
    with capture_logs() as logs:
        await SlackNotifier().send_approval_request("Rollback `api`", reference, "")

    assert len(slack) == 1
    assert failed_posts(logs) == []
    assert len(storage.list_keys("default/approval_expiry")) == 1


@pytest.mark.asyncio
async def test_unanswered_approval_is_reported_once(storage, slack):
    reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api")
    await SlackNotifier().send_approval_request("Rollback `api`", reference, "")
    notices = ApprovalExpiryNotices()
    channel = AsyncMock()
    expires_at = reference_expiry(reference)

    assert await notices.remind(channel, "default", now=expires_at - 1) == 0
    assert await notices.remind(channel, "default", now=expires_at + 1) == 1
    message = channel.send_message.call_args.args[0]
    assert "expired unanswered" in message
    assert "Rollback `api`" in message
    assert "nothing was run" in message
    assert await notices.remind(channel, "default", now=expires_at + 600) == 0
    channel.send_message.assert_awaited_once()


@pytest.mark.asyncio
async def test_reported_notice_is_removed_after_a_week(storage, slack):
    reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api")
    await SlackNotifier().send_approval_request("Rollback `api`", reference, "")
    notices = ApprovalExpiryNotices()
    expires_at = reference_expiry(reference)
    await notices.remind(AsyncMock(), "default", now=expires_at + 1)
    assert storage.list_keys("default/approval_expiry") != []
    await notices.remind(AsyncMock(), "default", now=expires_at + 8 * 86400)
    assert storage.list_keys("default/approval_expiry") == []


@pytest.mark.asyncio
async def test_used_approval_is_never_reported(storage, slack):
    store = CommandApprovalStore()
    reference = store.retain("kubectl rollout undo deployment/api")
    await SlackNotifier().send_approval_request("Rollback `api`", reference, "")
    assert store.resolve(reference) == "kubectl rollout undo deployment/api"

    channel = AsyncMock()
    assert await ApprovalExpiryNotices().remind(channel, "default", now=time.time() + 7200) == 0
    channel.send_message.assert_not_awaited()


@pytest.mark.asyncio
async def test_notices_are_scoped_to_their_org(storage, slack):
    with org_credentials("org-a"):
        reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api")
        await SlackNotifier().send_approval_request("Rollback `api`", reference, "")
    channel = AsyncMock()
    later = reference_expiry(reference) + 1
    assert await ApprovalExpiryNotices().remind(channel, "org-b", now=later) == 0
    assert await ApprovalExpiryNotices().remind(channel, "org-a", now=later) == 1


def tracked_reference(org_id, requested_ago):
    with org_credentials(org_id):
        reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api", ttl_seconds=4 * 3600)
        ApprovalExpiryNotices().track(reference, "Rollback `api`")
    notices = ApprovalExpiryNotices()
    key = notices.key(org_id, reference.split(":", 1)[1].split(" ", 1)[0])
    record = notices.storage.get_json(key)
    record["requested_at"] = int(time.time()) - requested_ago
    notices.storage.put_json(key, record)
    return reference


def test_late_approval_names_its_age(storage, env):
    client, execute, store, _ = env
    reference = tracked_reference("org-a", 3 * 3600 + 40 * 60)
    response = post_action(client, "approve_action", approval_value(command=reference))

    text = response.json()["text"]
    assert text.startswith("✅ Approved by <@U_ALICE> (requested 3h 40m ago; check it is still needed).")
    execute.assert_awaited_once_with(
        "INC-1", reference, org_id="org-a", approved_by={"slack_user_id": ANY, "slack_user_name": ANY}
    )
    assert decisions(store)[0]["decision"] == "approved"


def test_prompt_approval_has_no_age_note(storage, env):
    client, execute, _, _ = env
    reference = tracked_reference("org-a", 60)
    response = post_action(client, "approve_action", approval_value(command=reference))
    assert response.json()["text"].startswith("✅ Approved by <@U_ALICE>. Executing:")


def test_age_from_another_org_is_ignored(storage, env):
    client, _, _, _ = env
    reference = tracked_reference("org-b", 3 * 3600)
    response = post_action(client, "approve_action", approval_value(command=reference))
    assert "requested" not in response.json()["text"]


@pytest.mark.asyncio
async def test_reminder_pass_includes_expired_approvals(storage, slack, monkeypatch):
    reference = CommandApprovalStore().retain("kubectl rollout undo deployment/api", ttl_seconds=300)
    await SlackNotifier().send_approval_request("Rollback `api`", reference, "")
    monkeypatch.setattr(server, "_retention_org_ids", lambda: ["default"])
    monkeypatch.setattr(server.incident_store, "storage", storage)
    monkeypatch.setattr("services.approval_store.time.time", lambda: reference_expiry(reference) + 1)
    slack.clear()

    assert await server.run_containment_reminders() == 1
    assert "expired unanswered" in json.dumps(slack[0])


def test_failed_notice_cleanup_leaves_the_approval_unspent(storage):
    store = CommandApprovalStore()
    reference = store.retain("kubectl rollout undo deployment/api")
    original_delete = storage.delete

    def failing_delete(key):
        if "/approval_expiry/" in key:
            raise RuntimeError("storage unavailable")
        return original_delete(key)

    storage.delete = failing_delete
    with pytest.raises(RuntimeError):
        store.resolve(reference)
    storage.delete = original_delete
    assert store.resolve(reference) == "kubectl rollout undo deployment/api"
