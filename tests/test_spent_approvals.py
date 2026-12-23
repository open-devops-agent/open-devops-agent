"""Once a request is rejected or skipped, its approval never runs the change, and every reply is true."""
import asyncio
import contextlib
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from structlog.testing import capture_logs

from agent.core import DevOpsAgent
from api import server
from services.approval_store import ApprovalExpiryNotices, CommandApprovalStore, format_utc, reference_expiry
from services.incident_store import IncidentStore
from services.org_config import OrgConfig
from services.org_context import org_credentials
from storage.base import StorageProvider
from storage.memory_storage import MemoryStorage
from tests.test_approval_lifecycle import backend
from tests.test_containment import READ_ONLY_PREFIXES
from tests.test_slack_approvers import COMMAND, SIGNING_SECRET, approval_value, post_action, rejection_value

SUCCEEDED = {"success": True, "returncode": 0, "stdout": "done", "stderr": ""}
BLOCK = {"ip": "203.0.113.7", "provider": "aws", "resource_id": "acl-0abc"}
CORDON = "kubectl cordon node-7"
TTL = 3600
NOT_CANCELLED = "could not be cancelled"
ALREADY_USED = "may already have run"
STORAGE_ERRORS = [OSError("connection reset"), RuntimeError("storage unavailable")]
ORGS = ["default", "acme"]
WEEK = 7 * 86400
MARGIN = 3600
SENT_AT = int(time.time()) + 0.0001


def message(ts=f"{SENT_AT:.6f}", channel="C0OPS"):
    return {"type": "message", "message_ts": ts, "channel_id": channel, "is_ephemeral": False}


class Desk:
    """The real agent, store and Slack endpoint; only the shell and the Slack channel are fakes."""

    def __init__(self, agent, storage, channel, clock):
        self.agent = agent
        self.storage = storage
        self.channel = channel
        self.clock = clock
        self.client = TestClient(server.app, raise_server_exceptions=False)
        self.node_cordoned = False
        self.during_check = None
        self.checks = 0
        self.changes = []

    async def shell(self, command, host=None, **limits):
        if command.startswith("kubectl get node "):
            self.checks += 1
            hook, self.during_check = self.during_check, None
            if hook:
                await hook()
            return {**SUCCEEDED, "stdout": "true" if self.node_cordoned else ""}
        if command.startswith(READ_ONLY_PREFIXES):
            return SUCCEEDED
        self.changes.append(command)
        return SUCCEEDED

    def request(self, tool="block_ip", org_id="default", **inputs):
        context = {"org_id": org_id, "incident_id": "INC-3"}
        result = asyncio.run(self.agent.execute_tool(tool, inputs or BLOCK, context))
        assert result.get("requires_approval") is True, result
        with org_credentials(org_id):
            ApprovalExpiryNotices().track(result["command"], "Containment for INC-3")
        self.checks = 0
        return result["command"]

    def click(self, action_id, value, **options):
        response = post_action(self.client, action_id, value, **options)
        assert response.status_code == 200
        return response.json()

    def approve(self, command, org_id="default", **options):
        return self.click("approve_action", approval_value(org_id, command), **options)

    def reject(self, command, org_id="default", **options):
        return self.click("reject_action", rejection_value(org_id, command=command), **options)["text"]

    def logs(self, name, org_id="default"):
        keys = [key for key in self.storage.list_keys(f"{org_id}/logs") if f"/{name}-" in key]
        return [self.storage.get_json(key) for key in keys]

    def decisions(self, org_id="default"):
        return [record["decision"] for record in self.logs("approval", org_id)]

    def outcomes(self, org_id="default"):
        return [record["outcome"] for record in self.logs("approved-action", org_id)]

    def message_decisions(self, org_id="default"):
        return {key: self.storage.get_bytes(key) for key in self.storage.list_keys(f"{org_id}/message_decisions/")}

    def posted(self):
        return [call.args[0] for call in self.channel.send_message.await_args_list]

    def prechecks(self):
        return self.storage.list_keys("default/containment_precheck")

    @contextlib.contextmanager
    def failing(self, method, key_part, error):
        """Storage calls to ``method`` whose key contains ``key_part`` raise ``error``."""
        original = getattr(self.storage, method)

        def call(key, *args):
            if key_part in key:
                raise error
            return original(key, *args)

        setattr(self.storage, method, call)
        try:
            yield
        finally:
            setattr(self.storage, method, original)

    def approvals_down(self, error):
        return self.failing("list_keys", "/approvals/", error)


@pytest.fixture
def desk(monkeypatch):
    clock = SimpleNamespace(now=time.time())
    monkeypatch.setattr("time.time", lambda: clock.now)
    storage = MemoryStorage()
    monkeypatch.setattr("storage.factory.get_storage", lambda: storage)
    monkeypatch.setattr("services.org_context.OrgConfig", lambda: OrgConfig(storage=storage))
    monkeypatch.setenv("SLACK_SIGNING_SECRET", SIGNING_SECRET)
    for name in (
        "AGENT_EMERGENCY_STOP", "APPROVAL_TTL_SECONDS", "CONTAINMENT_APPROVAL_TTL_SECONDS",
        "CONTAINMENT_PROTECTED_CIDRS", "ORG_ID", "ORG_IDS", "SLACK_APPROVER_IDS",
    ):
        monkeypatch.delenv(name, raising=False)
    channel = AsyncMock()
    agent = DevOpsAgent()
    agent.incident_store = IncidentStore(storage)
    agent.notifier = channel
    desk = Desk(agent, storage, channel, clock)
    monkeypatch.setattr(agent.executor, "_exec", desk.shell)
    monkeypatch.setattr(server, "agent", agent)
    monkeypatch.setattr(server, "incident_store", agent.incident_store)
    monkeypatch.setattr(server, "SlackNotifier", lambda: channel)
    monkeypatch.setattr(server, "escalation_service", MagicMock(enabled=False, channels=[]))
    return desk


def assert_refused_as_rejected(reply, rejected_by, rejected_at):
    assert reply.get("response_type") == "ephemeral" and reply.get("replace_original") is False
    assert f"<@{rejected_by}> rejected" in reply["text"]
    assert format_utc(rejected_at) in reply["text"]
    assert "nothing was run" in reply["text"]
    assert "Ask the agent to request it again" in reply["text"]


def assert_too_old(reply):
    assert reply.get("response_type") == "ephemeral" and reply.get("replace_original") is False
    assert "too old to approve" in reply["text"]
    assert "nothing was run by this click" in reply["text"]
    assert "Ask the agent to request it again" in reply["text"]


def assert_plain_rejection(text, user_id="U_ALICE"):
    assert text.startswith(f"❌ Rejected by <@{user_id}>")
    assert NOT_CANCELLED not in text and ALREADY_USED not in text


# ─── Rejecting a reference ───────────────────────────────────────────────────


@pytest.mark.parametrize("org_id", ORGS)
def test_rejected_request_can_never_be_approved(desk, org_id):
    reference = desk.request(org_id=org_id)
    rejected_at = desk.clock.now
    assert_plain_rejection(desk.reject(reference, org_id, user_id="U_CAROL"), "U_CAROL")
    desk.clock.now += 600
    reply = desk.approve(reference, org_id)

    assert desk.changes == []
    assert_refused_as_rejected(reply, "U_CAROL", rejected_at)
    assert desk.decisions(org_id) == ["rejected", "denied"]
    assert desk.outcomes(org_id) == [] and desk.posted() == []


def test_reject_that_does_not_count_leaves_the_request_open(desk, monkeypatch):
    reference = desk.request(org_id="acme")
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U_ALICE")
    assert "not an approver" in desk.reject(reference, "acme", user_id="U_MALLORY")
    desk.reject(reference, "default")
    assert desk.changes == []
    assert desk.approve(reference, "acme")["text"].startswith("✅ Approved")
    assert len(desk.changes) == 1


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_unsaved_rejection_still_spends_the_request(desk, error):
    reference = desk.request()
    with desk.failing("put_json", ".claim", error):
        assert_plain_rejection(desk.reject(reference))
    desk.approve(reference)
    assert desk.changes == []


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_unreadable_rejection_still_runs_nothing(desk, error):
    reference = desk.request()
    desk.reject(reference)
    with desk.failing("get_json", ".claim", error):
        desk.approve(reference)
        assert ALREADY_USED in desk.reject(reference)
    assert desk.changes == []


def test_rejected_and_expired_request_answers_expired(desk):
    reference = desk.request()
    desk.reject(reference)
    desk.clock.now += TTL
    assert "expired" in desk.approve(reference)["text"]
    assert desk.decisions() == ["rejected", "expired"]
    assert desk.changes == []


def test_rejection_is_forgotten_once_the_request_has_expired(desk):
    reference = desk.request()
    desk.reject(reference)
    identifier = reference.split(":", 1)[1].split(" ", 1)[0]
    assert [key for key in desk.storage.list_keys("default/approvals/") if identifier in key] != []
    desk.clock.now += TTL
    CommandApprovalStore().cleanup()
    assert [key for key in desk.storage.list_keys("default/approvals/") if identifier in key] == []


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_reject_that_cannot_spend_says_so(desk, monkeypatch, error):
    reference = desk.request()
    escalate = AsyncMock()
    monkeypatch.setattr(
        server, "escalation_service", MagicMock(enabled=True, channels=["slack"], escalate=escalate)
    )
    with desk.approvals_down(error):
        text = desk.reject(reference)
    assert text.startswith("❌ Rejected by <@U_ALICE>")
    assert NOT_CANCELLED in text and "may still be open" in text and "click Reject again" in text
    assert f"until {format_utc(reference_expiry(reference))}" in text
    assert desk.decisions() == ["rejected"]
    escalate.assert_awaited_once()

    assert_plain_rejection(desk.reject(reference))
    desk.approve(reference)
    assert desk.changes == []


def test_reject_that_cannot_open_the_org_scope_says_so(desk, monkeypatch):
    reference = desk.request()
    monkeypatch.setattr(server, "_slack_approvers", lambda org_id: set())
    monkeypatch.setattr(server, "org_credentials", MagicMock(side_effect=OSError("connection reset")))
    text = desk.reject(reference)
    assert text.startswith("❌ Rejected by <@U_ALICE>") and NOT_CANCELLED in text
    assert desk.decisions() == ["rejected"]


def test_reject_after_the_change_ran_says_it_may_have_run(desk):
    reference = desk.request()
    desk.approve(reference)
    text = desk.reject(reference)
    assert text.startswith("❌ Rejected by <@U_ALICE>")
    assert ALREADY_USED in text and "did not stop it" in text and NOT_CANCELLED not in text
    assert "rejected" not in desk.approve(reference)["text"]
    assert len(desk.changes) == 1


def test_second_reject_keeps_the_first(desk):
    reference = desk.request()
    rejected_at = desk.clock.now
    desk.reject(reference, user_id="U_CAROL")
    desk.clock.now += 600
    assert_plain_rejection(desk.reject(reference, user_id="U_DAVE"), "U_DAVE")
    assert_refused_as_rejected(desk.approve(reference), "U_CAROL", rejected_at)
    assert desk.changes == []


@pytest.mark.parametrize("storage_up", [True, False])
def test_reject_after_expiry_adds_nothing_and_the_notice_is_sent(desk, storage_up):
    reference = desk.request()
    desk.clock.now += TTL
    with contextlib.nullcontext() if storage_up else desk.approvals_down(OSError("connection reset")):
        assert_plain_rejection(desk.reject(reference))
    asyncio.run(server.run_containment_reminders())
    assert [text for text in desk.posted() if "expired unanswered" in text] != []


def test_rejected_request_is_not_reported_as_unanswered(desk, monkeypatch):
    monkeypatch.setenv("ORG_IDS", "acme")
    for org_id in ORGS:
        desk.reject(desk.request(org_id=org_id), org_id)
    desk.clock.now += TTL
    assert asyncio.run(server.run_containment_reminders()) == 0
    assert desk.posted() == []


# ─── Raw commands: one decision record per Slack message ─────────────────────


@pytest.mark.parametrize("org_id", ORGS)
def test_rejected_raw_command_never_runs_from_that_message(desk, org_id):
    rejected_at = desk.clock.now
    text = desk.reject(COMMAND, org_id, user_id="U_CAROL", container=message())
    assert_plain_rejection(text, "U_CAROL")
    desk.clock.now += 6 * 86400
    reply = desk.approve(COMMAND, org_id, container=message())

    assert desk.changes == []
    assert_refused_as_rejected(reply, "U_CAROL", rejected_at)
    assert desk.decisions(org_id) == ["rejected", "denied"]
    assert desk.outcomes(org_id) == [] and desk.posted() == []


@pytest.mark.parametrize("other", [message(ts=f"{SENT_AT + 0.0001:.6f}"), message(channel="C0DEV")])
def test_rejection_does_not_reach_another_message_with_the_same_command(desk, other):
    desk.reject(COMMAND, container=message())
    assert desk.approve(COMMAND, container=other)["text"].startswith("✅ Approved")
    assert desk.changes == [COMMAND]


def test_second_raw_reject_keeps_the_first(desk):
    rejected_at = desk.clock.now
    desk.reject(COMMAND, user_id="U_CAROL", container=message())
    desk.clock.now += 600
    assert_plain_rejection(desk.reject(COMMAND, user_id="U_DAVE", container=message()), "U_DAVE")
    assert_refused_as_rejected(desk.approve(COMMAND, container=message()), "U_CAROL", rejected_at)
    assert desk.changes == []


def test_raw_reject_after_an_approval_stops_only_later_clicks(desk):
    desk.approve(COMMAND, container=message())
    desk.approve(COMMAND, container=message())
    assert desk.changes == [COMMAND, COMMAND]
    text = desk.reject(COMMAND, user_id="U_CAROL", container=message())
    assert text.startswith("❌ Rejected by <@U_CAROL>")
    assert ALREADY_USED in text and "did not stop it" in text
    assert_refused_as_rejected(desk.approve(COMMAND, container=message()), "U_CAROL", desk.clock.now)
    assert desk.changes == [COMMAND, COMMAND]


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_raw_approve_that_cannot_be_checked_runs_nothing(desk, error):
    with desk.failing("put_json_if_absent", "", error):
        reply = desk.approve(COMMAND, container=message())
    assert desk.changes == []
    assert reply.get("response_type") == "ephemeral" and reply.get("replace_original") is False
    assert "could not be checked" in reply["text"] and "nothing was run by this click" in reply["text"]
    assert desk.decisions() == ["denied"]

    assert desk.approve(COMMAND, container=message())["text"].startswith("✅ Approved")
    assert desk.changes == [COMMAND]


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_raw_reject_that_cannot_be_saved_says_so(desk, error):
    with desk.failing("put_json_if_absent", "", error):
        text = desk.reject(COMMAND, container=message())
    assert text.startswith("❌ Rejected by <@U_ALICE>")
    assert NOT_CANCELLED in text and "click Reject again" in text and "until" not in text
    assert desk.decisions() == ["rejected"]


def test_damaged_raw_rejection_still_runs_nothing(desk):
    desk.reject(COMMAND, container=message())
    [key] = desk.storage.list_keys("default/message_decisions/")
    desk.storage.put_json(key, None)
    assert "could not be checked" in desk.approve(COMMAND, container=message())["text"]
    assert desk.changes == []


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_raw_reject_that_cannot_replace_an_approval_says_so(desk, error):
    desk.approve(COMMAND, container=message())
    with desk.failing("put_json", "/message_decisions/", error):
        assert NOT_CANCELLED in desk.reject(COMMAND, container=message())


def test_refused_approver_leaves_no_decision_on_the_message(desk, monkeypatch):
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U_ALICE")
    reply = desk.approve(COMMAND, user_id="U_MALLORY", container=message())
    assert "not an approver" in reply["text"]
    assert_plain_rejection(desk.reject(COMMAND, container=message()))


def test_raw_approve_needs_atomic_storage(desk, monkeypatch):
    class CheckThenWrite(MemoryStorage):
        put_json_if_absent = StorageProvider.put_json_if_absent

    monkeypatch.setattr("storage.factory.get_storage", CheckThenWrite)
    assert "could not be checked" in desk.approve(COMMAND, container=message())["text"]
    assert desk.changes == []


@pytest.mark.parametrize(
    "fields",
    [{}, {"container": None}, {"container": "C0OPS"}, {"container": {"channel_id": "C0OPS"}},
     {"container": {"channel_id": "", "message_ts": "1765100000.000100"}}],
)
def test_click_that_names_no_message(desk, fields):
    text = desk.reject(COMMAND, **fields)
    assert text.startswith("❌ Rejected by <@U_ALICE>") and NOT_CANCELLED in text
    assert desk.approve(COMMAND, **fields)["text"].startswith("✅ Approved")
    assert desk.changes == [COMMAND]


def test_rejections_hold_on_every_storage_backend(desk, backend, monkeypatch):
    monkeypatch.setattr("storage.factory.get_storage", lambda: backend[0])
    reference = CommandApprovalStore().retain(COMMAND)
    assert_plain_rejection(desk.reject(reference))
    assert_refused_as_rejected(desk.approve(reference), "U_ALICE", desk.clock.now)
    assert desk.changes == []

    desk.approve(COMMAND, container=message())
    assert ALREADY_USED in desk.reject(COMMAND, container=message())
    assert_refused_as_rejected(desk.approve(COMMAND, container=message()), "U_ALICE", desk.clock.now)
    assert desk.changes == [COMMAND]


# ─── Raw commands: seven days to approve, then the record is deleted ─────────


@pytest.mark.parametrize("pruned", [True, False])
@pytest.mark.parametrize("org_id", ORGS)
def test_rejected_raw_command_stays_refused_after_its_record_is_deleted(desk, monkeypatch, org_id, pruned):
    monkeypatch.setenv("ORG_IDS", "acme")
    desk.reject(COMMAND, org_id, container=message())
    desk.clock.now += WEEK + MARGIN + 1
    if pruned:
        asyncio.run(server.run_retention_pass())
    records = desk.message_decisions(org_id)
    assert len(records) == (0 if pruned else 1)

    assert_too_old(desk.approve(COMMAND, org_id, container=message()))
    assert desk.changes == [] and desk.posted() == [] and desk.outcomes(org_id) == []
    assert desk.message_decisions(org_id) == records
    assert desk.decisions(org_id) == ["rejected", "expired"]


def test_raw_command_can_be_approved_for_seven_days(desk):
    desk.clock.now = SENT_AT + WEEK - 0.001
    assert desk.approve(COMMAND, container=message())["text"].startswith("✅ Approved")
    desk.clock.now = SENT_AT + WEEK
    assert_too_old(desk.approve(COMMAND, container=message()))
    assert desk.changes == [COMMAND]


@pytest.mark.parametrize("ts", ["soon", "nan", "inf", "-inf"])
def test_raw_command_from_a_message_of_unknown_age_never_runs(desk, ts):
    assert_too_old(desk.approve(COMMAND, container=message(ts=ts)))
    assert desk.changes == [] and desk.message_decisions() == {}


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_old_raw_command_is_refused_during_an_outage_but_only_to_an_approver(desk, monkeypatch, error):
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U_ALICE")
    desk.clock.now += WEEK
    with desk.failing("put_json_if_absent", "", error):
        assert "not an approver" in desk.approve(COMMAND, user_id="U_MALLORY", container=message())["text"]
        assert_too_old(desk.approve(COMMAND, container=message()))
    assert desk.changes == []


def test_age_limit_covers_only_raw_commands_with_a_message(desk):
    reference = desk.request()
    old = message(ts=f"{SENT_AT - 2 * WEEK:.6f}")
    assert desk.approve(reference, container=old)["text"].startswith("✅ Approved")
    assert len(desk.changes) == 1
    assert_plain_rejection(desk.reject(COMMAND, container=old))
    assert_too_old(desk.approve(COMMAND, container=old))
    desk.clock.now += 2 * WEEK
    assert desk.approve(COMMAND)["text"].startswith("✅ Approved")
    assert desk.changes[1:] == [COMMAND]


@pytest.mark.parametrize("server_behind", [0, 1, 300])
def test_rejection_outlives_the_approval_of_its_message(desk, server_behind):
    desk.clock.now = rejected_at = SENT_AT - server_behind
    desk.reject(COMMAND, user_id="U_CAROL", container=message())
    desk.clock.now = SENT_AT + WEEK - 0.001
    asyncio.run(server.run_retention_pass())
    assert_refused_as_rejected(desk.approve(COMMAND, container=message()), "U_CAROL", rejected_at)
    assert desk.changes == []

    desk.clock.now = int(rejected_at) + WEEK + MARGIN
    asyncio.run(server.run_retention_pass())
    assert len(desk.message_decisions()) == 1
    desk.clock.now += 1
    asyncio.run(server.run_retention_pass())
    assert desk.message_decisions() == {}


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_record_that_cannot_be_judged_or_deleted_is_kept_and_does_not_stop_the_others(desk, error):
    desk.reject(COMMAND, container=message())
    [(old_key, raw)] = desk.message_decisions().items()
    kept = {
        "-0.json": raw,  # its read raises
        "-1.json": raw,  # its delete raises
        "-2.json": b"not json",
        "-3.json": b"null",
        "-4.json": b"[1]",
        "-5.json": b'{"decision": "rejected"}',
        "-6.json": b'{"decision": "rejected", "at": "1"}',
        "-7.json": b'{"decision": "rejected", "at": true}',
    }
    kept = {f"default/message_decisions/{name}": body for name, body in kept.items()}
    for key, body in kept.items():
        desk.storage.put_bytes(key, body)
    assert list(desk.message_decisions())[-1] == old_key

    desk.clock.now += WEEK + MARGIN + 1
    with desk.failing("get_json", "/-0.json", error), desk.failing("delete", "/-1.json", error):
        with capture_logs() as logs:
            asyncio.run(server.run_retention_pass())
    assert desk.message_decisions() == kept
    assert [entry["key"] for entry in logs if entry["event"] == "message_decision_kept"] == list(kept)


@pytest.mark.parametrize("error", STORAGE_ERRORS)
@pytest.mark.parametrize(
    "failing_prefix, cleanup, orgs_left",
    [
        ("default/message_decisions", "prune_message_decisions", ["default"]),
        ("default/audit", "apply_retention", []),
        ("acme/audit", "apply_retention", []),
    ],
)
def test_failure_in_one_cleanup_does_not_stop_the_others(
    desk, monkeypatch, failing_prefix, cleanup, orgs_left, error
):
    monkeypatch.setenv("ORG_IDS", "acme")
    for org_id in ORGS:
        desk.reject(COMMAND, org_id, container=message())
    desk.clock.now += WEEK + MARGIN + 1
    with desk.failing("list_keys", failing_prefix, error), capture_logs() as logs:
        asyncio.run(server.run_retention_pass())
    assert [org_id for org_id in ORGS if desk.message_decisions(org_id)] == orgs_left
    failures = [
        (entry["org_id"], entry.get("cleanup")) for entry in logs if entry["event"] == "Retention cleanup failed"
    ]
    assert failures == [(failing_prefix.split("/")[0], cleanup)]


def test_cancelled_pruning_is_not_swallowed(desk):
    desk.reject(COMMAND, container=message())
    with desk.failing("get_json", "/message_decisions/", asyncio.CancelledError()):
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(server.run_retention_pass())


def test_old_records_are_deleted_on_every_storage_backend_without_audit_retention(desk, backend, monkeypatch):
    storage = backend[0]
    monkeypatch.setenv("AUDIT_RETENTION_DAYS", "0")
    monkeypatch.setattr("storage.factory.get_storage", lambda: storage)
    monkeypatch.setattr(server, "incident_store", IncidentStore(storage))
    assert server.incident_store.retention_days == 0
    desk.reject(COMMAND, container=message())
    assert len(storage.list_keys("default/message_decisions/")) == 1
    desk.clock.now += WEEK + MARGIN + 1
    asyncio.run(server.run_retention_pass())
    assert storage.list_keys("default/message_decisions/") == []


# ─── Skipped containment ─────────────────────────────────────────────────────


@pytest.mark.parametrize("error", STORAGE_ERRORS)
def test_skip_that_cannot_spend_is_reported_and_checked_again(desk, error):
    reference = desk.request("cordon_node", node="node-7")
    desk.node_cordoned = True
    with desk.approvals_down(error):
        desk.approve(reference)
    assert desk.outcomes() == ["skipped"]
    [text] = desk.posted()
    assert "skipped" in text and "could not be used up" in text and "until it expires" in text

    desk.clock.now += 1
    desk.approve(reference)
    assert desk.changes == [] and desk.checks == 2
    assert "Nothing changed." in desk.posted()[1]
    desk.node_cordoned = False
    desk.approve(reference)
    assert desk.changes == []


def test_overlapping_approvals_of_a_stale_target_run_nothing(desk):
    reference = desk.request("cordon_node", node="node-7")
    desk.node_cordoned = True

    async def second_click():
        await desk.agent.execute_approved_action("INC-1", reference, org_id="default")

    desk.during_check = second_click
    desk.approve(reference)
    assert desk.changes == []
    second, first = desk.posted()
    assert "Nothing changed." in second
    assert "skipped" in first and "Nothing changed" not in first


def test_skip_does_not_claim_nothing_changed_when_another_click_ran_the_change(desk):
    reference = desk.request("cordon_node", node="node-7")

    async def second_click():
        await desk.agent.execute_approved_action("INC-1", reference, org_id="default")
        desk.node_cordoned = True

    desk.during_check = second_click
    desk.approve(reference)
    assert desk.changes == [CORDON]
    executed, skipped = desk.posted()
    assert "Approved action executed" in executed
    assert "skipped" in skipped and "Nothing changed" not in skipped


def test_skip_whose_approval_expired_during_the_check(desk):
    reference = desk.request("cordon_node", node="node-7")
    desk.node_cordoned = True

    async def expire():
        desk.clock.now += TTL

    desk.during_check = expire
    desk.approve(reference)
    [text] = desk.posted()
    assert "expired" in text and "Nothing changed" not in text
    assert desk.changes == []


def test_click_during_the_emergency_stop_keeps_the_check(desk, monkeypatch):
    reference = desk.request("cordon_node", node="node-7")
    desk.node_cordoned = True
    monkeypatch.setenv("AGENT_EMERGENCY_STOP", "true")
    desk.approve(reference)
    monkeypatch.delenv("AGENT_EMERGENCY_STOP")
    assert desk.outcomes() == ["emergency_stop"]
    desk.clock.now += 1
    desk.approve(reference)
    assert desk.changes == [] and desk.checks == 1
    assert "skipped" in desk.posted()[-1]


def test_run_that_could_not_spend_keeps_the_check(desk):
    reference = desk.request("cordon_node", node="node-7")
    with desk.approvals_down(RuntimeError("storage unavailable")):
        desk.approve(reference)
    assert desk.outcomes() == ["blocked"]
    desk.node_cordoned = True
    desk.approve(reference)
    assert desk.changes == [] and desk.checks == 2


@pytest.mark.parametrize("cordoned, changes", [(True, []), (False, [CORDON])])
def test_check_is_deleted_once_the_approval_is_spent(desk, cordoned, changes):
    reference = desk.request("cordon_node", node="node-7")
    assert len(desk.prechecks()) == 1
    desk.node_cordoned = cordoned
    desk.approve(reference)
    assert desk.changes == changes
    assert desk.prechecks() == []


@pytest.mark.parametrize("error", STORAGE_ERRORS)
@pytest.mark.parametrize("cordoned, changes, result", [(True, [], "skipped"), (False, [CORDON], "executed")])
def test_check_that_cannot_be_deleted_does_not_hide_the_result(desk, cordoned, changes, result, error):
    reference = desk.request("cordon_node", node="node-7")
    desk.node_cordoned = cordoned
    with desk.failing("delete", "/containment_precheck/", error):
        desk.approve(reference)
    assert desk.changes == changes
    assert len(desk.posted()) == 1 and result in desk.posted()[0]
