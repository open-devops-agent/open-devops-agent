"""ALLOWED_NAMESPACES holds for every spelling of the namespace (GHSA-g799-4cp3-9hqh).

Only "-n <ns>" used to be checked, and only by run_kubectl. kubectl also takes
--namespace=ns, --namespace ns, -nns, -n=ns and grouped short flags, and with
no flag it acts on the kubeconfig's default namespace. run_shell_command never
checked at all.
"""
import pytest

from services.org_env import env_overlay
from tools import k8s_tools
from tools.executor import SafeExecutor
from tools.k8s_tools import K8sTools, namespace_refusal
from tools.kubectl_scope import kubectl_scope_problem

PLATFORM = {"default", "payments", "billing"}
ORG = "payments"


@pytest.fixture(autouse=True)
def platform_list(monkeypatch):
    monkeypatch.setattr(k8s_tools, "ALLOWED_NAMESPACES", set(PLATFORM))
    monkeypatch.setenv("AUTO_APPLY", "true")
    with env_overlay({"ALLOWED_NAMESPACES": ORG}):
        yield


@pytest.fixture
def ran(monkeypatch):
    commands = []

    async def fake_exec(self, command, host=None, **kwargs):
        commands.append(command)
        return {"success": True, "stdout": "", "stderr": "", "returncode": 0, "command": command}

    monkeypatch.setattr(SafeExecutor, "_exec", fake_exec)
    return commands


def scope(command):
    return kubectl_scope_problem(command, namespace_refusal)


# Every spelling from the advisory, each naming a namespace outside the org's list.
OUTSIDE = [
    "rollout restart deployment/api -n kube-system",
    "rollout restart deployment/api --namespace=kube-system",
    "rollout restart deployment/api --namespace kube-system",
    "rollout restart deployment/api -nkube-system",
    "rollout restart deployment/api -n=kube-system",
    "rollout restart deployment/api -n payments --namespace=kube-system",
    "rollout restart deployment/api --namespace=kube-system -n payments",
    "get pods --namespace=kube-system",
    "logs deploy/api -nkube-system",
    "get pods -wn kube-system",
    "exec -itn kube-system api -- ls",
    "get pods -n billing",  # allowed by the platform, not by this org
    "get pods -n ''",
]

# The namespace cannot be read from the command alone: a human has to approve.
UNCLEAR = [
    "get pods -A",
    "get pods --all-namespaces",
    "get pods --all-namespaces=true",
    "get pods -Ao wide",
    "rollout restart deployment/api",
    "get pods",
    "logs deploy/api",
    "get -f https://203.0.113.7/objects.yaml -n payments",
    "apply -f https://203.0.113.7/objects.yaml -n payments",
    "apply --filename=x.yaml -n payments",
    "apply -k ./overlay -n payments",
    "get --raw /api/v1/namespaces/kube-system/secrets",
    "get pods -n payments --context other",
    "get pods -n payments --kubeconfig=/etc/other/kubeconfig",
    "get pods -n payments -s https://203.0.113.7:6443",
    "get pods -n payments --token=abc",
    "get pods -n payments --as=system:admin",
    "get --selector nodes pods",
    "get pods -xn kube-system",
]

ALLOWED = [
    "get pods -n payments",
    "get pods --namespace=payments",
    "get pods --namespace payments",
    "get pods -npayments",
    "get pods -n=payments",
    "rollout restart deployment/api -n payments",
    "logs -f deploy/api -n payments",
    "get pods -n payments -o wide",
    "get pods -n payments -ojson",
    "get pods -n payments -l app=api",
    "get pods -n payments --all-namespaces=false",
    "exec -it api -n payments -- kubectl get pods -A",
    "get nodes",
    "get nodes -o wide",
    "get node/worker-1",
    "get nodes,namespaces",
    "get ns",
    "describe node worker-1",
    "top nodes",
    "version",
    "cluster-info",
    "api-resources",
]


@pytest.mark.parametrize("args", OUTSIDE)
def test_a_namespace_outside_the_list_is_blocked(args):
    verdict = scope(f"kubectl {args}")
    assert verdict is not None and verdict[0] == "blocked", verdict


@pytest.mark.parametrize("args", UNCLEAR)
def test_an_unclear_namespace_needs_approval(args):
    verdict = scope(f"kubectl {args}")
    assert verdict is not None and verdict[0] == "approval", verdict


@pytest.mark.parametrize("args", ALLOWED)
def test_an_allowed_or_cluster_scoped_command_passes(args):
    assert scope(f"kubectl {args}") is None


@pytest.mark.parametrize(
    "command",
    [
        "kubectl get pods -n payments; kubectl get pods -n kube-system",
        "kubectl get pods -n payments && /usr/local/bin/kubectl get pods --namespace=kube-system",
        "sudo kubectl get pods -nkube-system",
        "KUBECTL get pods -n kube-system",
        "kubectl get pods -n kube-system | grep api",
    ],
)
def test_every_kubectl_in_a_command_is_checked(command):
    verdict = scope(command)
    assert verdict is not None and verdict[0] == "blocked", verdict


def test_unparseable_kubectl_needs_approval():
    assert scope("kubectl get pods -n 'payments")[0] == "approval"


def test_commands_without_kubectl_are_not_affected():
    assert scope("journalctl -n 50") is None
    assert scope("helm list -n kube-system") is None


# --- through the agent's tools ---------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("args", OUTSIDE)
async def test_run_kubectl_never_runs_outside_the_list(ran, args):
    result = await K8sTools().run_kubectl(args, auto_apply=True)

    assert ran == []
    assert result["blocked"] is True
    assert result.get("requires_approval") is False


@pytest.mark.asyncio
@pytest.mark.parametrize("args", OUTSIDE)
async def test_run_shell_command_never_runs_outside_the_list(ran, args):
    result = await SafeExecutor().run_safe(f"kubectl {args}")

    assert ran == []
    assert result["blocked"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("args", UNCLEAR)
async def test_unclear_commands_wait_for_approval_even_with_auto_apply(ran, args):
    result = await K8sTools().run_kubectl(args, auto_apply=True)

    assert ran == []
    assert result["requires_approval"] is True
    assert "approval_payload" in result


@pytest.mark.asyncio
async def test_an_allowed_namespace_still_auto_runs(ran):
    result = await K8sTools().run_kubectl("rollout restart deployment/api --namespace=payments")

    assert result["success"] is True
    assert ran == ["kubectl rollout restart deployment/api --namespace=payments"]


@pytest.mark.asyncio
async def test_cluster_scoped_reads_still_run(ran):
    await SafeExecutor().run_safe("kubectl get nodes -o wide")

    assert ran == ["kubectl get nodes -o wide"]


@pytest.mark.asyncio
async def test_a_destructive_command_is_still_permanently_blocked(ran, monkeypatch):
    monkeypatch.setattr("tools.executor.SafeExecutor._permanently_blocked",
                        lambda self, command, reason, host: _async({"permanently_blocked": True}))

    result = await SafeExecutor().run_safe("kubectl delete pod api --namespace=kube-system")

    assert result == {"permanently_blocked": True}
    assert ran == []


async def _async(value):
    return value


def test_the_platform_list_is_a_ceiling_for_the_org():
    with env_overlay({"ALLOWED_NAMESPACES": "payments,kube-system"}):
        assert scope("kubectl get pods -n kube-system")[0] == "blocked"
        assert scope("kubectl get pods -n payments") is None


@pytest.mark.asyncio
async def test_a_manifest_without_a_namespace_is_not_auto_applied(ran):
    manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n  namespace: kube-system\n"

    result = await K8sTools().apply_manifest(manifest, dry_run=False, auto_apply=True)

    assert result["requires_approval"] is True
    assert all("--dry-run=client" in command for command in ran)


@pytest.mark.asyncio
async def test_a_manifest_with_an_allowed_namespace_is_still_auto_applied(ran):
    manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"

    result = await K8sTools().apply_manifest(manifest, dry_run=False, namespace="payments", auto_apply=True)

    assert result["success"] is True
    assert len(ran) == 1 and "--dry-run" not in ran[0] and "-n payments" in ran[0]
