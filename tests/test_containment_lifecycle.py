"""The containment record says what happened to the request, from the Slack click to the block's expiry (#209)."""
import asyncio
import copy
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from mcp.server.fastmcp.exceptions import ToolError
from structlog.testing import capture_logs

from agent.core import DevOpsAgent
from api import server
from devops_mcp.server import create_mcp_server
from services.incident_store import IncidentStore
from services.org_config import OrgConfig
from services.pii_scrubber import scrub_value
from storage.memory_storage import MemoryStorage
from tests.test_containment import READ_ONLY_PREFIXES
from tests.test_slack_approvers import SIGNING_SECRET, approval_value, post_action, rejection_value
from tools.containment import expire_open_records, record_containment_outcome

START = datetime(2026, 12, 7, 9, 0, tzinfo=timezone.utc)
TTL = timedelta(hours=1)
SUCCEEDED = {"success": True, "returncode": 0, "stdout": "done", "stderr": ""}
FAILED = {"success": False, "returncode": 1, "stdout": "", "stderr": "AccessDenied"}
BLOCK = {"ip": "203.0.113.7", "provider": "aws", "resource_id": "acl-0abc", "expires_hours": 6}
AWS_KEY = {"provider": "aws", "key_id": "AKIA" + "ABCDEFGHIJKLMNOP", "principal": "ci-bot"}
GCP_KEY = {"provider": "gcp", "key_id": "ab12" * 10, "principal": "ci-bot@acme-prod.iam.gserviceaccount.com"}


@pytest.fixture
def clock(monkeypatch):
    clock = SimpleNamespace(now=START)

    class Datetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.now.astimezone(tz)

    for module in ("agent.core", "api.server", "storage.base", "tools.containment"):
        monkeypatch.setattr(f"{module}.datetime", Datetime)
    monkeypatch.setattr("time.time", lambda: clock.now.timestamp())
    return clock


class Desk:
    """One org's agent, Slack channel and storage; only the shell and Slack are fakes."""

    def __init__(self, agent, storage, channel):
        self.agent = agent
        self.storage = storage
        self.channel = channel
        self.client = TestClient(server.app)
        self.result = SUCCEEDED
        self.node_unschedulable = ""
        self.changes = []

    async def shell(self, command, host=None, **limits):
        if command.startswith("kubectl get node "):
            return {**SUCCEEDED, "stdout": self.node_unschedulable}
        if command.startswith(READ_ONLY_PREFIXES):
            return SUCCEEDED
        self.changes.append(command)
        if isinstance(self.result, Exception):
            raise self.result
        return await self.result() if callable(self.result) else self.result

    def request(self, tool, org_id="default", **inputs):
        context = {"org_id": org_id, "incident_id": "INC-3"}
        result = asyncio.run(self.agent.execute_tool(tool, inputs, context))
        assert result.get("requires_approval") is True, result
        return result

    def approve(self, request, org_id="default"):
        return post_action(self.client, "approve_action", approval_value(org_id, request["command"])).json()["text"]

    def reject(self, request, org_id="default"):
        value = rejection_value(org_id, command=request["command"])
        return post_action(self.client, "reject_action", value).json()["text"]

    def sweep(self):
        return asyncio.run(server.run_containment_reminders())

    def record(self, org_id="default"):
        [key] = [k for k in self.storage.list_keys(f"{org_id}/logs") if "/containment-" in k]
        return self.storage.get_json(key)

    def open_records(self):
        return self.storage.list_keys("default/containment_open")


@pytest.fixture
def desk(monkeypatch, clock):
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
    desk = Desk(agent, storage, channel)
    monkeypatch.setattr(agent.executor, "_exec", desk.shell)
    monkeypatch.setattr(server, "agent", agent)
    monkeypatch.setattr(server, "incident_store", agent.incident_store)
    monkeypatch.setattr(server, "SlackNotifier", lambda: channel)
    monkeypatch.setattr(server, "escalation_service", MagicMock(enabled=False, channels=[]))
    return desk


def test_approved_change_is_applied(desk, clock):
    request = desk.request("cordon_node", node="node-7")
    assert desk.record()["status"] == "pending_approval"
    clock.now += timedelta(minutes=20)
    desk.approve(request)
    record = desk.record()
    assert record["status"] == "applied"
    assert record["applied_at"] == clock.now.isoformat()
    assert record["requested_at"] == START.isoformat()
    assert desk.changes == ["kubectl cordon node-7"]


def test_approved_change_of_another_org_is_applied(desk):
    request = desk.request("block_ip", org_id="acme", **BLOCK)
    desk.approve(request, org_id="acme")
    assert desk.record("acme")["status"] == "applied"


def test_failed_change_is_failed(desk, clock):
    request = desk.request("block_ip", **BLOCK)
    desk.result = FAILED
    desk.approve(request)
    record = desk.record()
    assert record["status"] == "failed" and record["applied_at"] == clock.now.isoformat()


def test_executor_error_is_failed_and_still_raised(desk, clock):
    request = desk.request("block_ip", **BLOCK)
    desk.result = RuntimeError("ssh: connection refused")
    with pytest.raises(RuntimeError, match="connection refused"):
        desk.approve(request)
    record = desk.record()
    assert record["status"] == "failed" and record["applied_at"] == clock.now.isoformat()


def test_change_the_recheck_skipped_is_skipped(desk):
    request = desk.request("cordon_node", node="node-7")
    desk.node_unschedulable = "true"
    desk.approve(request)
    record = desk.record()
    assert record["status"] == "skipped" and "applied_at" not in record
    assert desk.changes == []


def test_emergency_stop_leaves_the_request_open(desk, monkeypatch):
    request = desk.request("block_ip", **BLOCK)
    monkeypatch.setenv("AGENT_EMERGENCY_STOP", "true")
    desk.approve(request)
    assert desk.record()["status"] == "pending_approval"
    monkeypatch.delenv("AGENT_EMERGENCY_STOP")
    desk.approve(request)
    assert desk.record()["status"] == "applied"


def test_run_that_starts_after_the_approval_expired_is_not_failed(desk, clock):
    request = desk.request("block_ip", **BLOCK)
    clock.now += TTL
    asyncio.run(desk.agent.execute_approved_action("PENDING", request["command"], org_id="default"))
    [audit] = desk.agent.incident_store.list_approved_actions("default")
    assert audit["outcome"] == "blocked"
    assert desk.record()["status"] == "pending_approval"


@pytest.mark.parametrize("click", ["approve", "reject"])
def test_later_click_leaves_an_applied_record_alone(desk, clock, click):
    request = desk.request("block_ip", **BLOCK)
    desk.approve(request)
    applied = desk.record()
    assert applied["status"] == "applied"
    clock.now += timedelta(minutes=1)
    getattr(desk, click)(request)
    clock.now += TTL
    getattr(desk, click)(request)
    desk.sweep()
    assert desk.record() == applied
    assert len(desk.changes) == 1


def test_rejected_request_stays_rejected_after_it_expires(desk, clock):
    request = desk.request("block_ip", **BLOCK)
    desk.reject(request)
    assert desk.record()["status"] == "rejected"
    clock.now += TTL
    desk.sweep()
    assert "expired" in desk.approve(request)
    assert desk.record()["status"] == "rejected"


def test_rejected_request_cannot_be_approved_later(desk):
    request = desk.request("block_ip", **BLOCK)
    desk.reject(request)
    reply = desk.approve(request)
    assert "rejected this request" in reply and "nothing was run" in reply
    assert desk.changes == []
    record = desk.record()
    assert record["status"] == "rejected" and "applied_at" not in record


def test_run_after_a_skip_that_could_not_use_up_the_approval_is_applied(desk, monkeypatch):
    request = desk.request("cordon_node", node="node-7")
    desk.node_unschedulable = "true"
    with monkeypatch.context() as patch:
        patch.setattr("agent.core.CommandApprovalStore", MagicMock(side_effect=RuntimeError("storage unavailable")))
        desk.approve(request)
    assert desk.record()["status"] == "skipped"
    desk.node_unschedulable = ""
    desk.approve(request)
    assert desk.changes == ["kubectl cordon node-7"]
    assert desk.record()["status"] == "applied"


def test_run_that_another_click_skipped_meanwhile_is_applied(desk):
    request = desk.request("cordon_node", node="node-7")

    async def second_click():
        desk.node_unschedulable = "true"
        await desk.agent.execute_approved_action("INC-1", request["command"], org_id="default")
        return SUCCEEDED

    desk.result = second_click
    desk.approve(request)
    assert desk.changes == ["kubectl cordon node-7"]
    assert desk.record()["status"] == "applied"


@pytest.mark.parametrize("delete_fails", [False, True])
@pytest.mark.parametrize("result, status", [(SUCCEEDED, "applied"), (FAILED, "failed")])
def test_late_skip_leaves_the_result_of_the_run_alone(desk, clock, monkeypatch, result, status, delete_fails):
    request = desk.request("cordon_node", node="node-7")
    desk.result = result
    delete = desk.storage.delete

    def failing_delete(key):
        if delete_fails and "/containment_open/" in key:
            raise OSError("disk full")
        return delete(key)

    monkeypatch.setattr(desk.storage, "delete", failing_delete)
    desk.approve(request)
    assert len(desk.open_records()) == delete_fails
    finished = desk.record()
    assert finished["status"] == status
    record_containment_outcome(desk.storage, "default", request["command"], "skipped", clock.now)
    assert desk.record() == finished


def test_click_after_expiry_marks_it_expired(desk, clock):
    request = desk.request("block_ip", **BLOCK)
    clock.now += TTL
    assert "expired" in desk.approve(request)
    record = desk.record()
    assert record["status"] == "expired" and "applied_at" not in record


def test_unanswered_request_is_expired_by_the_sweep(desk, clock):
    desk.request("block_ip", **BLOCK)
    clock.now += TTL - timedelta(seconds=1)
    desk.sweep()
    assert desk.record()["status"] == "pending_approval"
    clock.now += timedelta(seconds=1)
    assert desk.sweep() == 0
    assert desk.record()["status"] == "expired"


def test_run_that_finishes_after_the_sweep_is_applied(desk, clock):
    request = desk.request("block_ip", **BLOCK)
    clock.now += TTL - timedelta(seconds=1)
    seen = []

    async def slow_change():
        clock.now += timedelta(minutes=2)
        await server.run_containment_reminders()
        seen.append(desk.record()["status"])
        return SUCCEEDED

    desk.result = slow_change
    desk.approve(request)
    assert seen == ["expired"]
    record = desk.record()
    assert record["status"] == "applied" and record["applied_at"] == clock.now.isoformat()


def test_denied_click_changes_nothing(desk, monkeypatch):
    request = desk.request("block_ip", **BLOCK)
    before = copy.deepcopy(desk.storage._objects)
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U_BOB")
    assert "not an approver" in desk.approve(request)
    assert "not an approver" in desk.reject(request)
    assert {key: desk.storage._objects.get(key) for key in before} == before
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U_ALICE")
    desk.reject(request)
    assert desk.record()["status"] == "rejected"


def test_another_orgs_click_changes_nothing(desk):
    request = desk.request("block_ip", **BLOCK)
    desk.reject(request, org_id="other")
    desk.approve(request, org_id="other")
    assert desk.record()["status"] == "pending_approval"
    assert desk.changes == []
    desk.approve(request)
    assert desk.record()["status"] == "applied"


@pytest.mark.parametrize("end", ["unanswered", "rejected", "failed"])
def test_block_that_was_never_applied_gets_no_reminder(desk, clock, end):
    request = desk.request("block_ip", **BLOCK)
    if end == "rejected":
        desk.reject(request)
    if end == "failed":
        desk.result = FAILED
        desk.approve(request)
    desk.channel.send_message.reset_mock()
    clock.now += timedelta(days=2)
    assert desk.sweep() == 0
    desk.channel.send_message.assert_not_awaited()


def test_block_expiry_counts_from_when_it_was_applied(desk, clock, monkeypatch):
    monkeypatch.setenv("CONTAINMENT_APPROVAL_TTL_SECONDS", "14400")
    request = desk.request("block_ip", **BLOCK)
    assert request.get("duration_hours") == 6 and "expires_at" not in request
    text = desk.channel.send_approval_request.call_args.args[0]
    assert "Expires 6h after it is applied (you'll get a reminder)" in text
    clock.now += timedelta(hours=3)
    desk.approve(request)
    expires_at = START + timedelta(hours=9)
    assert desk.record()["expires_at"] == expires_at.isoformat()

    desk.channel.send_message.reset_mock()
    clock.now = expires_at - timedelta(seconds=1)
    assert desk.sweep() == 0
    clock.now = expires_at
    assert desk.sweep() == 1
    message = desk.channel.send_message.await_args.args[0]
    assert request["reverse"][0] in message and "INC-3" in message and expires_at.isoformat() in message
    clock.now += timedelta(hours=1)
    assert desk.sweep() == 0


def test_expiry_record_of_an_older_version_still_gets_its_reminder(desk, clock):
    reverse = "aws ec2 delete-network-acl-entry --network-acl-id acl-0abc --ingress --rule-number 20"
    desk.storage.put_json("default/containment_expiry/block_ip-0a1b2c3d.json", {
        "action": "block_ip", "action_id": "block_ip-0a1b2c3d", "incident_id": "INC-1", "org_id": "default",
        "reverse": [reverse], "status": "pending_approval", "requested_at": START.isoformat(),
        "expires_at": (START + timedelta(hours=1)).isoformat(),
    })
    clock.now += timedelta(hours=2)
    assert desk.sweep() == 1
    assert reverse in desk.channel.send_message.await_args.args[0]
    assert desk.sweep() == 0


def test_status_is_updated_in_place_after_the_month_changes(desk, clock):
    clock.now = datetime(2026, 12, 31, 23, 50, tzinfo=timezone.utc)
    key_id = "AKIA" + "ABCDEFGHIJKLMNOP"
    request = desk.request("disable_access_key", provider="aws", key_id=key_id, principal="ci-bot")
    clock.now += timedelta(minutes=30)
    desk.approve(request)
    [key] = [k for k in desk.storage.list_keys("default/logs") if "/containment-" in k]
    assert key.startswith("default/logs/2026/12/INC-3/")
    assert desk.record()["status"] == "applied"
    assert key_id not in str(desk.record())


def test_request_is_sent_only_once_its_records_exist(desk):
    async def approve_at_once(text, reference, encoded):
        await desk.agent.execute_approved_action("PENDING", reference, org_id="default")

    desk.channel.send_approval_request.side_effect = approve_at_once
    desk.request("block_ip", **BLOCK)
    assert desk.changes
    assert desk.record()["status"] == "applied"


@pytest.mark.parametrize("broken, status, audited", [
    ("approved-action-", "applied", 0),
    ("containment", "pending_approval", 1),
])
def test_storage_failure_does_not_hide_the_result(desk, monkeypatch, broken, status, audited):
    request = desk.request("block_ip", **BLOCK)
    put_json = desk.storage.put_json

    def failing_put(key, data):
        if broken in key:
            raise OSError("disk full")
        return put_json(key, data)

    monkeypatch.setattr(desk.storage, "put_json", failing_put)
    desk.approve(request)
    assert "Approved action executed" in desk.channel.send_message.await_args.args[0]
    assert desk.record()["status"] == status
    assert len(desk.agent.incident_store.list_approved_actions("default")) == audited


def test_run_whose_log_write_failed_is_not_expired_by_the_sweep(desk, clock, monkeypatch):
    request = desk.request("block_ip", **BLOCK)
    put_json = desk.storage.put_json

    def failing_put(key, data):
        if "/containment-" in key:
            raise OSError("disk full")
        return put_json(key, data)

    with monkeypatch.context() as patch:
        patch.setattr(desk.storage, "put_json", failing_put)
        desk.approve(request)
    assert len(desk.changes) == 1
    clock.now += TTL
    desk.sweep()
    assert desk.record()["status"] != "expired"


def test_storage_failure_does_not_replace_the_executor_error(desk, monkeypatch):
    request = desk.request("block_ip", **BLOCK)

    async def fail_with_storage_down():
        for method in ("get_json", "put_json"):
            monkeypatch.setattr(desk.storage, method, MagicMock(side_effect=OSError("disk full")))
        raise RuntimeError("ssh: connection refused")

    desk.result = fail_with_storage_down
    with pytest.raises(RuntimeError, match="connection refused"):
        desk.approve(request)


def test_open_record_is_removed_after_the_run(desk):
    request = desk.request("block_ip", **BLOCK)
    assert len(desk.open_records()) == 1
    desk.approve(request)
    assert desk.open_records() == []


@pytest.mark.parametrize("click, status", [(None, "expired"), ("reject", "rejected"), ("approve", "skipped")])
def test_open_record_is_removed_a_day_after_the_approval_expired(desk, clock, click, status):
    request = desk.request("cordon_node", node="node-7")
    desk.node_unschedulable = "true"
    if click:
        getattr(desk, click)(request)
    clock.now += TTL
    desk.sweep()
    assert len(desk.open_records()) == 1
    clock.now += timedelta(days=1)
    desk.sweep()
    assert desk.open_records() == []
    assert desk.record()["status"] == status


@pytest.mark.parametrize("malformed", [
    b"{",
    b'{"reference": "r", "record": {"status": "pending_approval"}}',
    b'{"reference": "r", "expires_at": "soon", "record": {"status": "pending_approval"}}',
    b'{"reference": "r", "expires_at": 0}',
    b'{"reference": "r", "expires_at": 0, "record": "pending_approval"}',
    b'{"reference": "r", "expires_at": 0, "record": {}}',
    b'{"expires_at": 0, "record": {"status": "pending_approval"}}',
], ids=[
    "not JSON", "no expires_at", "expires_at of the wrong type", "no record", "record of the wrong type",
    "no status", "no reference",
])
def test_malformed_open_record_does_not_stop_the_sweep(desk, clock, malformed):
    desk.request("block_ip", **BLOCK)
    key = "default/containment_open/0.json"
    desk.storage.put_bytes(key, malformed)
    assert desk.open_records()[0] == key
    clock.now += TTL
    desk.sweep()
    assert desk.record()["status"] == "expired"
    assert desk.storage.get_bytes(key) == malformed


def test_storage_failure_stops_the_sweep_of_open_records(desk, monkeypatch):
    desk.request("block_ip", **BLOCK)
    monkeypatch.setattr(desk.storage, "get_json", MagicMock(side_effect=OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        expire_open_records(desk.storage, "default")


@pytest.fixture
def listing(desk, monkeypatch):
    """The containment route, called with the org's own viewer token."""
    for name in ("API_ADMIN_TOKEN", "API_AUTH_DISABLED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("API_ORG_TOKENS", "acme:viewer=acme-viewer, acme2:viewer=acme2-viewer")

    def get(query="", org_id="acme"):
        headers = {"Authorization": f"Bearer {org_id}-viewer"}
        response = desk.client.get(f"/orgs/{org_id}/containment{query}", headers=headers)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body == {"org_id": org_id, "total": len(body["containment"]), "containment": body["containment"]}
        return body["containment"]

    return get


@pytest.fixture
def list_tool(desk, monkeypatch):
    monkeypatch.delenv("MCP_ORG_ID", raising=False)
    monkeypatch.setattr("devops_mcp.server.IncidentStore", lambda: desk.agent.incident_store)
    mcp = create_mcp_server(host="127.0.0.1", port=8090)

    def call(**arguments):
        assert "list_containment" in {tool.name for tool in asyncio.run(mcp.list_tools())}
        result = asyncio.run(mcp.call_tool("list_containment", arguments))
        content = result[0] if isinstance(result, tuple) else result
        return json.loads(content[0].text)

    return call


def request_every_outcome(desk, clock):
    """All four kinds applied, then one failed, one rejected and one pending, a minute apart."""
    applied = []
    for tool, inputs in (
        ("isolate_pod", {"namespace": "default", "pod": "api-1"}),
        ("cordon_node", {"node": "node-7"}),
        ("disable_access_key", AWS_KEY),
        ("block_ip", BLOCK),
    ):
        applied.append(desk.request(tool, org_id="acme", **inputs))
        desk.approve(applied[-1], org_id="acme")
        clock.now += timedelta(minutes=1)
    failed = desk.request("cordon_node", org_id="acme", node="node-8")
    desk.result = FAILED
    desk.approve(failed, org_id="acme")
    clock.now += timedelta(minutes=1)
    rejected = desk.request("cordon_node", org_id="acme", node="node-9")
    desk.reject(rejected, org_id="acme")
    clock.now += timedelta(minutes=1)
    pending = desk.request("disable_access_key", org_id="acme", **GCP_KEY)
    return applied, [failed, rejected, pending]


def ids(items):
    return [item["action_id"] for item in items]


def test_applied_containment_of_every_kind_is_listed_with_its_reverse(desk, clock, listing):
    applied, _ = request_every_outcome(desk, clock)
    items = listing("?status=applied")
    assert ids(items) == ids(reversed(applied))
    assert [item["reverse"] for item in items] == [scrub_value(request["reverse"]) for request in reversed(applied)]
    assert {item["status"] for item in items} == {"applied"}


def test_every_request_is_listed_newest_first_without_its_approval_reference(desk, clock, listing):
    applied, others = request_every_outcome(desk, clock)
    items = listing()
    assert ids(items) == ids(reversed(applied + others))
    assert [item["status"] for item in items] == ["pending_approval", "rejected", "failed"] + ["applied"] * 4
    assert ids(listing("?status=pending_approval")) == ids(others[-1:])
    for request in applied + others:
        assert request["command"] not in json.dumps(items)


def test_listed_block_has_the_fields_an_operator_needs_and_no_others(desk, clock, listing):
    request = desk.request("block_ip", org_id="acme", **BLOCK)
    clock.now += timedelta(minutes=5)
    desk.approve(request, org_id="acme")
    assert listing() == [{
        "action": "block_ip",
        "action_id": request["action_id"],
        "incident_id": "INC-3",
        "status": "applied",
        "description": request["description"],
        "target": {"provider": "aws", "cidr": "203.0.113.7/32", "resource": "acl-0abc"},
        "reverse": request["reverse"],
        "reverse_note": request["reverse_note"],
        "requested_at": START.isoformat(),
        "applied_at": clock.now.isoformat(),
        "duration_hours": 6,
        "expires_at": (clock.now + timedelta(hours=6)).isoformat(),
    }]


def test_an_org_does_not_see_the_containment_of_another(desk, listing):
    requests = {org_id: desk.request("cordon_node", org_id=org_id, node="node-7") for org_id in ("acme", "acme2")}
    for org_id, request in requests.items():
        assert ids(listing(org_id=org_id)) == [request["action_id"]]


@pytest.mark.parametrize("inputs, hidden, reverse", [
    (AWS_KEY, AWS_KEY["key_id"], [
        "aws iam update-access-key --user-name ci-bot --access-key-id [REDACTED_AWS_KEY] --status Active",
        "aws iam delete-user-policy --user-name ci-bot --policy-name AgentRevokeOlderSessions",
    ]),
    (GCP_KEY, GCP_KEY["principal"], [
        f"gcloud iam service-accounts keys enable {GCP_KEY['key_id']} --iam-account [REDACTED_EMAIL]",
    ]),
], ids=["aws", "gcp"])
def test_reverse_of_a_disabled_key_shows_where_a_value_was_redacted(desk, listing, inputs, hidden, reverse):
    desk.approve(desk.request("disable_access_key", org_id="acme", **inputs), org_id="acme")
    [item] = listing("?status=applied")
    assert item["reverse"] == reverse
    assert hidden not in json.dumps(item)


def test_record_stored_before_a_redaction_existed_is_listed_redacted(desk, listing):
    secret = AWS_KEY["key_id"]
    desk.storage.put_json("acme/logs/2026/12/INC-3/containment-disable_access_key-1.json", {
        "action_id": "disable_access_key-1", "status": "applied", "requested_at": START.isoformat(),
        "description": f"disable AWS key `{secret}`", "target": {"access_key_id": secret}, "reverse": [secret],
    })
    [item] = listing()
    assert item["description"] == "disable AWS key `[REDACTED_AWS_KEY]`"
    assert item["target"] == {"access_key_id": "[REDACTED_AWS_KEY]"} and item["reverse"] == ["[REDACTED_AWS_KEY]"]


def test_unreadable_records_do_not_hide_the_others(desk, monkeypatch, listing):
    request = desk.request("cordon_node", org_id="acme", node="node-7")
    folder = "acme/logs/2026/12/INC-9"
    for name, body in {
        "0": b"{", "1": b"\xff", "2": b'[{"status": "applied"}]',
        "3": b'{"action_id": "no-date"}', "4": b'{"action_id": "numeric-date", "requested_at": 5}',
    }.items():
        desk.storage.put_bytes(f"{folder}/containment-{name}.json", body)
    list_keys = desk.storage.list_keys
    monkeypatch.setattr(
        desk.storage, "list_keys", lambda prefix: [f"{folder}/containment-gone.json", *list_keys(prefix)]
    )
    with capture_logs() as logs:
        items = listing()
    assert items[0]["action_id"] == request["action_id"]
    assert sorted(ids(items[1:])) == ["no-date", "numeric-date"]
    warned = [entry["key"] for entry in logs if entry["event"] == "containment_record_unreadable"]
    assert warned == [f"{folder}/containment-0.json", f"{folder}/containment-1.json"]


@pytest.mark.parametrize("method", ["list_keys", "get_json"])
def test_storage_failure_is_not_a_shorter_list(desk, monkeypatch, listing, method):
    desk.request("cordon_node", org_id="acme", node="node-7")
    monkeypatch.setattr(desk.storage, method, MagicMock(side_effect=OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        listing()


def test_unknown_status_is_refused(desk, monkeypatch, list_tool):
    monkeypatch.setenv("API_AUTH_DISABLED", "true")
    assert desk.client.get("/orgs/acme/containment?status=active").status_code == 422
    with pytest.raises(ToolError, match="Input should be 'pending_approval'"):
        list_tool(org_id="acme", status="active")


def test_tool_lists_applied_containment_unless_asked_for_all(desk, clock, listing, list_tool):
    applied, _ = request_every_outcome(desk, clock)
    active = list_tool(org_id="acme")
    assert ids(active["containment"]) == ids(reversed(applied))
    assert active == {"org_id": "acme", "total": 4, "containment": listing("?status=applied")}
    assert list_tool(org_id="acme", status=None) == {"org_id": "acme", "total": 7, "containment": listing()}


def test_tool_bound_to_an_org_refuses_another(desk, monkeypatch, list_tool):
    request = desk.request("cordon_node", org_id="acme", node="node-7")
    monkeypatch.setenv("MCP_ORG_ID", "acme")
    assert ids(list_tool(status=None)["containment"]) == [request["action_id"]]
    with pytest.raises(ToolError, match="bound to org 'acme'"):
        list_tool(org_id="acme2")
