import json
from unittest.mock import AsyncMock

import pytest

from agent.core import DevOpsAgent
from services.approval_store import CommandApprovalStore
from services.incident_store import IncidentStore
from services.org_context import org_credentials
from storage.memory_storage import MemoryStorage
from tests.test_containment import Recorder, approved_command
from tools.containment import ContainmentTools
from tools.containment import (
    PRECHECK_CATEGORY,
    precheck_key,
    precheck_verdict,
    prune_prechecks,
    save_precheck,
    stale_containment_reason,
)

APPROVER = {"slack_user_id": "U_ALICE", "slack_user_name": "alice"}
CHANGE = "kubectl cordon node-7"
POD_CHECK = "kubectl get pod api-6d9f -n prod -o 'jsonpath={.status.phase}'"


class Executor:
    def __init__(self, check_result):
        self.check_result = check_result
        self.calls = []

    async def run(self, command, host=None, **limits):
        self.calls.append(command)
        if command.startswith("kubectl get "):
            return self.check_result
        return {"success": True, "returncode": 0, "stdout": "done", "stderr": "", "command": CHANGE}


@pytest.fixture
def storage(monkeypatch):
    shared = MemoryStorage()
    monkeypatch.setattr("storage.factory.get_storage", lambda: shared)
    monkeypatch.delenv("AGENT_EMERGENCY_STOP", raising=False)
    monkeypatch.delenv("APPROVAL_TTL_SECONDS", raising=False)
    return shared


@pytest.fixture
def tools(storage):
    containment = ContainmentTools(Recorder(), AsyncMock(), IncidentStore(storage=storage))
    containment.storage = storage
    return containment


def retain(org_id="acme"):
    with org_credentials(org_id):
        return CommandApprovalStore().retain(CHANGE)


def pod_precheck():
    return {"kind": "pod", "target": "Pod `prod/api-6d9f`", "command": POD_CHECK}


@pytest.mark.asyncio
async def test_isolate_pod_saves_a_read_only_precheck(tools):
    result = await tools.isolate_pod("INC-7", "prod", "api-6d9f")
    reference = result["command"]
    record = tools.storage.get_json(precheck_key(tools.storage, "default", reference))
    assert record["kind"] == "pod"
    assert record["command"] == POD_CHECK
    assert record["reference"] == reference
    assert record["expires_at"] > 0
    assert approved_command(result).startswith("kubectl label pod api-6d9f")


@pytest.mark.asyncio
async def test_cordon_node_saves_a_read_only_precheck(tools):
    result = await tools.cordon_node("INC-7", "node-7")
    record = tools.storage.get_json(precheck_key(tools.storage, "default", result["command"]))
    assert record["kind"] == "node"
    assert record["command"] == "kubectl get node node-7 -o 'jsonpath={.spec.unschedulable}'"


GCP_SA = "ci-runner@acme-prod.iam.gserviceaccount.com"
GCP_KEY = "a" * 40
GCP_CHECK = f"gcloud iam service-accounts keys list --iam-account {GCP_SA} --format=json"


def gcp_keys(*pairs):
    keys = []
    for key_id, disabled in pairs:
        item = {"name": f"projects/acme-prod/serviceAccounts/{GCP_SA}/keys/{key_id}", "keyType": "USER_MANAGED"}
        if disabled:
            item["disabled"] = True
        keys.append(item)
    return json.dumps(keys)


@pytest.mark.asyncio
async def test_gcp_key_saves_a_read_only_precheck(tools):
    result = await tools.disable_access_key("INC-2", "gcp", GCP_KEY, GCP_SA)
    record = tools.storage.get_json(precheck_key(tools.storage, "default", result["command"]))
    assert record["kind"] == "gcp_key"
    assert record["key_id"] == GCP_KEY
    assert record["command"] == GCP_CHECK


@pytest.mark.asyncio
async def test_aws_key_saves_no_precheck(tools):
    await tools.disable_access_key("INC-2", "aws", "AKIAABCDEFGHIJKLMNOP", "ci-bot")
    assert tools.storage.list_keys(tools.storage.org_prefix("default", PRECHECK_CATEGORY)) == []


@pytest.mark.parametrize(
    "result, expected",
    [
        ({"success": True, "stdout": gcp_keys((GCP_KEY, True))}, "is already disabled"),
        ({"success": True, "stdout": gcp_keys(("b" * 40, True), (GCP_KEY, False))}, None),
        ({"success": True, "stdout": gcp_keys(("b" * 40, True))}, None),
        ({"success": True, "stdout": "[]"}, None),
        ({"success": True, "stdout": "not json"}, None),
        ({"success": True, "stdout": "{}"}, None),
        ({"success": False, "stderr": "NotFound: service account does not exist"}, None),
    ],
)
def test_gcp_key_verdict(result, expected):
    assert precheck_verdict("gcp_key", result, GCP_KEY) == expected


def test_gcp_key_verdict_needs_the_key_id():
    assert precheck_verdict("gcp_key", {"success": True, "stdout": gcp_keys((GCP_KEY, True))}) is None


@pytest.mark.asyncio
async def test_disabled_gcp_key_names_the_key(storage):
    reference = retain()
    precheck = {"kind": "gcp_key", "target": f"GCP key `{GCP_KEY}` of `{GCP_SA}`", "key_id": GCP_KEY,
                "command": GCP_CHECK}
    save_precheck(storage, "acme", reference, precheck)

    class Gcloud:
        def __init__(self):
            self.calls = []

        async def run(self, command, host=None, **limits):
            self.calls.append(command)
            return {"success": True, "stdout": gcp_keys((GCP_KEY, True))}

    executor = Gcloud()
    reason = await stale_containment_reason(executor, storage, "acme", reference)
    assert reason == f"GCP key `{GCP_KEY}` of `{GCP_SA}` is already disabled"
    assert executor.calls == [GCP_CHECK]


@pytest.mark.asyncio
async def test_dry_run_saves_no_precheck(tools):
    await tools.isolate_pod("INC-7", "prod", "api-6d9f", dry_run=True)
    assert tools.storage.list_keys(tools.storage.org_prefix("default", PRECHECK_CATEGORY)) == []


@pytest.mark.parametrize(
    "kind, result, expected",
    [
        ("pod", {"success": False, "stderr": 'Error from server (NotFound): pods "api-6d9f" not found'},
         "no longer exists"),
        ("pod", {"success": True, "stdout": "Succeeded"}, "is no longer running (phase Succeeded)"),
        ("pod", {"success": True, "stdout": "Failed\n"}, "is no longer running (phase Failed)"),
        ("pod", {"success": True, "stdout": "Running"}, None),
        ("pod", {"success": True, "stdout": "Pending"}, None),
        ("node", {"success": True, "stdout": "true"}, "is already cordoned"),
        ("node", {"success": True, "stdout": ""}, None),
        ("node", {"success": False, "stderr": 'Error from server (NotFound): nodes "node-7" not found'},
         "no longer exists"),
        ("pod", {"success": False, "stderr": "Unable to connect to the server: dial tcp: i/o timeout"}, None),
        ("pod", {"success": False, "error": "ssh: connection refused"}, None),
    ],
)
def test_precheck_verdict(kind, result, expected):
    assert precheck_verdict(kind, result) == expected


@pytest.mark.asyncio
async def test_stale_reason_names_the_target_and_keeps_the_record(storage):
    reference = retain()
    save_precheck(storage, "acme", reference, pod_precheck())
    executor = Executor({"success": False, "stderr": "Error from server (NotFound): pods not found"})
    reason = await stale_containment_reason(executor, storage, "acme", reference)
    assert reason == "Pod `prod/api-6d9f` no longer exists"
    assert executor.calls == [POD_CHECK]
    assert storage.get_json(precheck_key(storage, "acme", reference))["command"] == POD_CHECK


@pytest.mark.asyncio
async def test_no_record_or_another_org_runs_no_check(storage):
    reference = retain()
    save_precheck(storage, "acme", reference, pod_precheck())
    executor = Executor({"success": True, "stdout": "Succeeded"})
    assert await stale_containment_reason(executor, storage, "other", reference) is None
    assert await stale_containment_reason(executor, storage, "acme", CHANGE) is None
    assert executor.calls == []


@pytest.mark.asyncio
async def test_a_failing_check_does_not_block_the_change(storage):
    reference = retain()
    save_precheck(storage, "acme", reference, pod_precheck())

    class Broken:
        async def run(self, command, host=None, **limits):
            raise RuntimeError("kubectl missing")

    assert await stale_containment_reason(Broken(), storage, "acme", reference) is None


@pytest.fixture
def agent(storage):
    instance = DevOpsAgent()
    instance.incident_store = IncidentStore(storage)
    instance.notifier.send_message = AsyncMock()
    return instance


@pytest.mark.asyncio
async def test_stale_containment_is_skipped_recorded_and_spent(agent, storage):
    reference = retain()
    save_precheck(storage, "acme", reference, pod_precheck())
    executor = Executor({"success": True, "stdout": "Failed"})
    agent.executor = executor
    await agent.execute_approved_action("INC-7", reference, org_id="acme", approved_by=APPROVER)

    assert executor.calls == [POD_CHECK]
    [record] = agent.incident_store.list_approved_actions("acme")
    assert record["outcome"] == "skipped" and record["success"] is False
    assert "is no longer running (phase Failed)" in record["message"]
    assert record["approved_by"] == APPROVER
    text = agent.notifier.send_message.call_args.args[0]
    assert "skipped" in text and "Nothing changed" in text
    with org_credentials("acme"):
        assert CommandApprovalStore().resolve(reference) is None


@pytest.mark.asyncio
async def test_live_target_runs_the_approved_change(agent, storage):
    reference = retain()
    save_precheck(storage, "acme", reference, pod_precheck())
    executor = Executor({"success": True, "stdout": "Running"})
    agent.executor = executor
    await agent.execute_approved_action("INC-7", reference, org_id="acme", approved_by=APPROVER)

    assert executor.calls == [POD_CHECK, reference]
    [record] = agent.incident_store.list_approved_actions("acme")
    assert record["outcome"] == "succeeded"


def test_prune_removes_expired_and_malformed_prechecks(storage):
    reference = retain()
    save_precheck(storage, "acme", reference, pod_precheck())
    expired = "agent-approval:" + "00000001" + "a" * 24
    save_precheck(storage, "acme", expired, pod_precheck())
    storage.put_json(storage.org_prefix("acme", PRECHECK_CATEGORY, "junk.json"), {"kind": "pod"})

    assert prune_prechecks(storage, "acme") == 2
    assert storage.list_keys(storage.org_prefix("acme", PRECHECK_CATEGORY)) == [
        precheck_key(storage, "acme", reference)
    ]
