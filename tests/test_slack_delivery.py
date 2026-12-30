"""What the callers record when Slack does not take a message (#303)."""
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from agent.core import DevOpsAgent
from services.approval_store import ApprovalExpiryNotices
from services.escalation import EscalationDecision, EscalationService
from storage.memory_storage import MemoryStorage
from tests.test_slack_click_replies import slack
from tools.containment import remind_expired_blocks
from tools.notify import SlackNotifier

EXPIRED = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
EVERY_PASS = timedelta(seconds=300)
WEEK = timedelta(days=7)


def answer_with(status):
    return lambda request: httpx.Response(status)


def unreachable(request):
    raise httpx.ConnectError("down")


FAILURES = pytest.mark.parametrize(
    "answer", [answer_with(404), answer_with(500), answer_with(302), unreachable, None],
    ids=["404", "500", "302", "unreachable", "no webhook"],
)


@pytest.fixture
def webhook(slack, monkeypatch):
    def set_answer(answer):
        if answer is None:
            monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
            return
        monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://slack.example/T0HOOK")
        slack.answer = answer

    set_answer(answer_with(200))
    slack.set_answer = set_answer
    return slack


async def escalate():
    service = EscalationService()
    service.channels = ["slack"]
    decision = EscalationDecision(should_escalate=True, reasons=["unresolved"], summary="s", description="d")
    return (await service.escalate(decision, "INC-1", "default"))["channels"]["slack"]


async def notify_slack():
    agent = DevOpsAgent()
    return await agent.execute_tool("notify_slack", {"message": "hi"}, {"org_id": "default", "incident_id": "INC-1"})


@pytest.mark.asyncio
@pytest.mark.parametrize("send", [escalate, notify_slack])
@FAILURES
async def test_sent_says_whether_slack_accepted_the_message(webhook, send, answer):
    assert await send() == {"sent": True}
    webhook.set_answer(answer)
    assert await send() == {"sent": False}


async def remind_block(storage, now):
    return await remind_expired_blocks(storage, SlackNotifier(), "default", now=now)


async def remind_approval(storage, now):
    return await ApprovalExpiryNotices(storage).remind(SlackNotifier(), "default", now=now.timestamp())


BLOCK = (remind_block, "default/containment_expiry/block_ip-1.json", {
    "action_id": "block_ip-1", "incident_id": "INC-1", "reverse": ["undo"], "expires_at": EXPIRED.isoformat(),
})
APPROVAL = (remind_approval, "default/approval_expiry/1.json", {
    "reference": "agent-approval:1", "summary": "Roll back", "expires_at": int(EXPIRED.timestamp()),
})
REMINDERS = pytest.mark.parametrize("remind, key, record", [BLOCK, APPROVAL], ids=["block", "approval"])


async def passes(remind, storage, start, end):
    """Run the reminder loop from start to end; returns how many reminders it counted as sent."""
    sent, now = 0, start
    while now < end:
        sent += await remind(storage, now)
        now += EVERY_PASS
    return sent


@pytest.mark.asyncio
@REMINDERS
@FAILURES
async def test_failed_reminder_is_sent_once_slack_accepts_it(webhook, remind, key, record, answer):
    storage = MemoryStorage()
    storage.put_json(key, record)
    webhook.set_answer(answer)
    outage_end = EXPIRED + timedelta(hours=1)
    assert await passes(remind, storage, EXPIRED, outage_end) == 0

    webhook.set_answer(answer_with(200))
    webhook.requests.clear()
    # The wait doubles the time since the expiry, so it is never longer than the outage was.
    assert await passes(remind, storage, outage_end, outage_end + timedelta(hours=1, minutes=5)) == 1
    assert await passes(remind, storage, outage_end + timedelta(hours=2), EXPIRED + timedelta(days=2)) == 0
    assert len(webhook.requests) == 1


@pytest.mark.asyncio
@REMINDERS
async def test_broken_webhook_gets_few_posts_for_a_record_and_none_after_a_while(webhook, remind, key, record):
    storage = MemoryStorage()
    storage.put_json(key, record)
    webhook.set_answer(answer_with(404))
    assert await passes(remind, storage, EXPIRED, EXPIRED + 2 * WEEK) == 0
    assert 5 <= len(webhook.requests) <= 15

    webhook.requests.clear()
    assert await passes(remind, storage, EXPIRED + 2 * WEEK, EXPIRED + 3 * WEEK) == 0
    assert webhook.requests == []


@pytest.mark.asyncio
@REMINDERS
async def test_reminder_first_due_long_after_the_expiry_is_still_sent(webhook, remind, key, record):
    storage = MemoryStorage()
    storage.put_json(key, record)
    assert await remind(storage, EXPIRED + 5 * WEEK) == 1
    assert len(webhook.requests) == 1
