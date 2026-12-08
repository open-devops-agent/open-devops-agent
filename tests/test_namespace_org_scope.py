"""ALLOWED_NAMESPACES is evaluated per org at call time, not once at import (#262)."""

from services.org_env import env_overlay
from tools import helm_tools, k8s_tools

PLATFORM = {"default", "payments", "billing"}


def test_org_namespace_list_is_applied_per_org(monkeypatch):
    for module in (k8s_tools, helm_tools):
        monkeypatch.setattr(module, "ALLOWED_NAMESPACES", set(PLATFORM))

    k8s = k8s_tools.K8sTools.__new__(k8s_tools.K8sTools)
    helm = helm_tools.HelmTools.__new__(helm_tools.HelmTools)

    # org-a narrows the platform list to payments; org-b is limited to billing.
    with env_overlay({"ALLOWED_NAMESPACES": "payments"}):
        assert k8s._check_namespace("payments") is None
        blocked = k8s._check_namespace("billing")
        assert blocked is not None and blocked["blocked"], (
            f"namespace 'billing' should be refused for org-a, got {blocked!r}"
        )
        blocked = helm._check_namespace("billing")
        assert blocked is not None and blocked["blocked"], (
            f"helm namespace 'billing' should be refused for org-a, got {blocked!r}"
        )

    with env_overlay({"ALLOWED_NAMESPACES": "billing"}):
        assert helm._check_namespace("billing") is None
        blocked = helm._check_namespace("payments")
        assert blocked is not None and blocked["blocked"], (
            f"helm namespace 'payments' should be refused for org-b, got {blocked!r}"
        )

    # An org list wider than the platform list is narrowed: payments-only platform.
    monkeypatch.setattr(k8s_tools, "ALLOWED_NAMESPACES", {"payments"})
    with env_overlay({"ALLOWED_NAMESPACES": "payments,billing"}):
        blocked = k8s._check_namespace("billing")
        assert blocked is not None and blocked["blocked"], (
            f"namespace 'billing' outside platform list should be refused, got {blocked!r}"
        )
        assert k8s._check_namespace("payments") is None
