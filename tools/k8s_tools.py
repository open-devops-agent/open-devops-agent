"""
Kubernetes Tools
Handles manifest application, rollbacks, and kubectl operations.
"""
import base64
import os
import shlex
import tempfile
from typing import Optional

import structlog

from services.approval_store import CommandApprovalStore
from tools.executor import SafeExecutor
from tools.notify import neutralise_backticks

log = structlog.get_logger()

ALLOWED_NAMESPACES = set(
    ns.strip()
    for ns in os.getenv("ALLOWED_NAMESPACES", "default").split(",")
    if ns.strip()
)


def namespace_refusal(namespace: str) -> Optional[str]:
    """Why ``namespace`` is not allowed for the current org, or None.

    The platform list is fixed at start-up; the org list is read per call so
    each org's ALLOWED_NAMESPACES applies (#262). A namespace must pass both.
    """
    org_allowed = {
        ns.strip() for ns in os.getenv("ALLOWED_NAMESPACES", "default").split(",") if ns.strip()
    }
    if ALLOWED_NAMESPACES and namespace not in ALLOWED_NAMESPACES:
        return f"Namespace '{namespace}' not in ALLOWED_NAMESPACES: {sorted(ALLOWED_NAMESPACES)}"
    if org_allowed and namespace not in org_allowed:
        return f"Namespace '{namespace}' not in ALLOWED_NAMESPACES: {sorted(org_allowed)}"
    return None


class K8sTools:
    def __init__(self):
        self.executor = SafeExecutor()

    def _check_namespace(self, namespace: str) -> Optional[dict]:
        refusal = namespace_refusal(namespace)
        return {"blocked": True, "error": refusal} if refusal else None

    async def apply_manifest(
        self,
        manifest_yaml: str,
        dry_run: bool = True,
        namespace: Optional[str] = None,
        auto_apply: bool = False,
        notifier=None,
    ) -> dict:
        """Apply a K8s manifest. Always dry-run first."""
        if namespace:
            blocked = self._check_namespace(namespace)
            if blocked:
                return blocked

        # Write manifest to temp file
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as f:
            f.write(manifest_yaml)
            tmp_path = f.name

        ns_flag = f" -n {shlex.quote(namespace)}" if namespace else ""
        # Without a namespace the manifest's own metadata.namespace decides where it
        # lands, so it is not auto-applied (GHSA-g799-4cp3-9hqh). With one, kubectl
        # refuses objects that name a different namespace.
        needs_approval = not dry_run and (not auto_apply or not namespace)
        try:
            # Without approval only a client-side dry run may reach kubectl.
            validate_only = dry_run or needs_approval
            dry_flag = " --dry-run=client" if validate_only else ""
            cmd = f"kubectl apply -f {shlex.quote(tmp_path)}{ns_flag}{dry_flag}"
            result = await self.executor.run(cmd)
        finally:
            os.unlink(tmp_path)

        if not needs_approval:
            return result
        if not result.get("success"):
            return {
                "success": False,
                "blocked": True,
                "message": "Manifest failed kubectl --dry-run=client validation; nothing was applied.",
                "dry_run_output": result.get("stdout"),
                "dry_run_error": result.get("stderr") or result.get("error"),
            }

        # The temp file is gone by the time a human approves, so the approved
        # command carries the manifest itself (base64 is shell-safe).
        encoded_manifest = base64.b64encode(manifest_yaml.encode()).decode()
        live_cmd = f"printf %s {encoded_manifest} | base64 --decode | kubectl apply -f -{ns_flag}"
        try:
            approval_cmd = CommandApprovalStore().retain(live_cmd)
        except (RuntimeError, ValueError) as exc:
            return {"success": False, "blocked": True, "error": f"Could not request approval: {exc}"}

        encoded = base64.b64encode(approval_cmd.encode()).decode()
        if notifier:
            await notifier.send_approval_request(
                f"Apply K8s manifest to namespace `{neutralise_backticks(namespace or 'current context')}`",
                approval_cmd,
                encoded,
            )
        return {
            "blocked": True,
            "requires_approval": True,
            "command": approval_cmd,
            "approval_payload": encoded,
            "message": "Manifest passed kubectl --dry-run=client. Approval request sent to Slack; nothing was applied.",
            "dry_run_output": result.get("stdout"),
        }

    async def run_kubectl(self, command: str, auto_apply: bool = False) -> dict:
        """Run a kubectl command with safety checks.

        run_safe checks the namespace of every kubectl invocation, whichever
        spelling names it (GHSA-g799-4cp3-9hqh), for this tool and run_shell_command alike.
        """
        return await self.executor.run_safe(f"kubectl {command}")

    async def rollback(
        self,
        deployment: str,
        namespace: str,
        revision: Optional[int] = None,
        auto_apply: bool = False,
        notifier=None,
    ) -> dict:
        """Roll back a deployment to previous or specific revision."""
        blocked = self._check_namespace(namespace)
        if blocked:
            return blocked

        rev_flag = f"--to-revision={revision}" if revision else ""
        cmd = f"kubectl rollout undo deployment/{deployment} -n {namespace} {rev_flag}".strip()

        if not auto_apply and notifier:
            encoded = base64.b64encode(cmd.encode()).decode()
            await notifier.send_approval_request(
                f"Rollback `{neutralise_backticks(deployment)}` in `{neutralise_backticks(namespace)}`",
                cmd,
                encoded,
            )
            return {
                "blocked": True,
                "requires_approval": True,
                "message": f"Rollback approval request sent to Slack for {deployment}.",
            }

        return await self.executor.run(cmd)
