"""The k8s ConfigMap must not override the storage a deployment's Secret selects.

deployment.yaml lists the ConfigMap after the Secret in envFrom, so any key both set wins from the ConfigMap.
"""
import ast
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIGMAP = REPO_ROOT / "k8s" / "service-configmap.yaml"

# STORAGE_PATH only locates the PVC mount; it selects nothing and holds no credential.
CONFIGMAP_MAY_SET = {"STORAGE_PATH"}


def _storage_env_names() -> set[str]:
    """Every environment variable the storage factory and the backends read."""
    names: set[str] = set()
    for path in (REPO_ROOT / "storage").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "getenv"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                names.add(node.args[0].value)
    return names


def test_configmap_sets_no_storage_selection_or_credential_key():
    storage_env = _storage_env_names() - CONFIGMAP_MAY_SET
    assert "STORAGE_PROVIDER" in storage_env  # the derivation found the factory's reads

    docs = [d for d in yaml.safe_load_all(CONFIGMAP.read_text()) if d]
    data = next(d for d in docs if d["kind"] == "ConfigMap")["data"]

    overriding = sorted(storage_env & set(data))
    assert not overriding, f"the ConfigMap would override the Secret's {overriding}"
