"""Neither the k8s ConfigMap nor the Deployment's env may override the storage the Secret selects.

deployment.yaml lists the ConfigMap after the Secret in envFrom, so any key both set wins from the ConfigMap,
and an `env:` entry wins over both.
"""
import ast
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIGMAP = REPO_ROOT / "k8s" / "service-configmap.yaml"
DEPLOYMENT = REPO_ROOT / "k8s" / "deployment.yaml"

# STORAGE_PATH only locates the PVC mount; it selects nothing and holds no credential.
CONFIGMAP_MAY_SET = {"STORAGE_PATH"}

# Credentials the SDKs read from the environment themselves: boto3 and DefaultAzureCredential
# (s3_storage.py, azure_storage.py) walk their default chains, GCS (gcs_storage.py) uses ADC.
SDK_CHAIN_ENV = {
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "AZURE_TENANT_ID",
}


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


def _forbidden() -> set[str]:
    return (_storage_env_names() | SDK_CHAIN_ENV) - CONFIGMAP_MAY_SET


def test_configmap_sets_no_storage_selection_or_credential_key():
    assert "STORAGE_PROVIDER" in _forbidden()  # the derivation found the factory's reads

    docs = [d for d in yaml.safe_load_all(CONFIGMAP.read_text()) if d]
    data = next(d for d in docs if d["kind"] == "ConfigMap")["data"]

    overriding = sorted(_forbidden() & set(data))
    assert not overriding, f"the ConfigMap would override the Secret's {overriding}"


def test_deployment_env_sets_no_storage_selection_or_credential_key():
    docs = [d for d in yaml.safe_load_all(DEPLOYMENT.read_text()) if d]
    containers = next(d for d in docs if d["kind"] == "Deployment")["spec"]["template"]["spec"]["containers"]
    names = {e["name"] for c in containers for e in c.get("env", [])}

    overriding = sorted(_forbidden() & names)
    assert not overriding, f"the Deployment's env would override the Secret's {overriding}"
