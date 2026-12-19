"""Per-org settings may not reach the platform's files or internal network.

An org admin can save settings for its org. File paths must stay under
ORG_FILE_ROOT/<org_id>/, and URLs may not point at cloud metadata, link-local or (by
default) loopback and private addresses. Checked on save and again on every use.
"""
import ipaddress
import os
import socket

import pytest

from services import org_boundaries as ob
from services.org_config import CredentialValidationError, OrgConfig, resolve_org_credentials
from services.org_env import env_overlay
from storage.memory_storage import MemoryStorage

PUBLIC = "93.184.216.34"


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    ob._resolved.clear()
    monkeypatch.delenv("ORG_FILE_ROOT", raising=False)
    monkeypatch.delenv("ORG_URL_ALLOW_PRIVATE", raising=False)
    monkeypatch.delenv("CREDENTIAL_VALIDATION", raising=False)
    monkeypatch.delenv("AUTO_APPLY", raising=False)
    monkeypatch.delenv("MAX_ORG_AUTO_APPLY", raising=False)
    yield
    ob._resolved.clear()


@pytest.fixture
def dns(monkeypatch):
    """Resolve the names a test registers; IP literals resolve as themselves."""
    names = {}
    real = socket.getaddrinfo

    def fake(host, port, *args, **kwargs):
        if host in names:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (names[host], 0))]
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if host.replace(".", "").replace("x", "").isalnum() and any(c.isdigit() for c in host):
                return real(host, port, *args, **kwargs)  # 2130706433, 0x7f000001, 127.1
            raise socket.gaierror("not found")
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(ob.socket, "getaddrinfo", fake)
    return names


@pytest.fixture
def store():
    return OrgConfig(storage=MemoryStorage())


# ─── Addresses ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://[fd00:ec2::254]/latest",
        "http://100.100.100.200/latest/meta-data",
        "http://[::ffff:169.254.169.254]/",
        "http://0.0.0.0:9090",
        "http://224.0.0.1",
    ],
)
def test_metadata_and_link_local_are_always_refused(dns, monkeypatch, url):
    monkeypatch.setenv("ORG_URL_ALLOW_PRIVATE", "true")
    assert ob.url_problem(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:9090",
        "http://localhost:9090",
        "http://[::1]:11434",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://127.1/",
        "http://10.0.0.5:3000",
        "http://192.168.1.10",
        "http://172.16.0.1",
        "http://100.64.0.1",
        "http://[fd12:3456::1]/",
    ],
)
def test_loopback_and_private_need_the_operator_opt_in(dns, monkeypatch, url):
    dns["localhost"] = "127.0.0.1"
    assert ob.url_problem(url)
    ob._resolved.clear()
    monkeypatch.setenv("ORG_URL_ALLOW_PRIVATE", "true")
    assert ob.url_problem(url) is None


def test_a_hostname_is_judged_by_what_it_resolves_to(dns):
    dns["metadata.google.internal"] = "169.254.169.254"
    dns["sneaky.example"] = "10.1.2.3"
    dns["gitlab.example.com"] = PUBLIC
    assert ob.url_problem("http://metadata.google.internal/computeMetadata/v1/")
    assert ob.url_problem("https://sneaky.example/api")
    assert ob.url_problem("https://gitlab.example.com") is None


def test_public_and_unresolvable_hosts_are_allowed(dns):
    assert ob.url_problem("https://8.8.8.8/") is None
    assert ob.url_problem("http://jenkins.internal:8080") is None  # doesn't resolve: nothing to reach


def test_smtp_host_is_an_address_too(dns):
    assert ob.boundary_problems("org-a", {"EMAIL_SMTP_HOST": "127.0.0.1"})
    assert not ob.boundary_problems("org-a", {"EMAIL_SMTP_HOST": PUBLIC})


# ─── File paths ─────────────────────────────────────────────────────────────


def test_file_paths_are_refused_without_org_file_root():
    problems = ob.boundary_problems(
        "org-a", {"KUBECONFIG": "/root/.kube/config", "GOOGLE_APPLICATION_CREDENTIALS": "/etc/sa.json"}
    )
    assert set(problems) == {"KUBECONFIG", "GOOGLE_APPLICATION_CREDENTIALS"}


def test_file_paths_must_be_under_the_orgs_own_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("ORG_FILE_ROOT", str(tmp_path))
    (tmp_path / "org-a").mkdir()
    (tmp_path / "org-b").mkdir()
    own = tmp_path / "org-a" / "kubeconfig"
    other = tmp_path / "org-b" / "kubeconfig"
    own.write_text("x")
    other.write_text("x")

    assert ob.file_path_problem("org-a", str(own)) is None
    assert ob.file_path_problem("org-a", str(other))
    assert ob.file_path_problem("org-a", str(tmp_path / "org-a" / ".." / "org-b" / "kubeconfig"))
    assert ob.file_path_problem("org-a", "org-a/kubeconfig")  # relative
    assert ob.file_path_problem("org-a", "/var/run/secrets/kubernetes.io/serviceaccount/token")
    assert ob.file_path_problem("org-a", f"{own}{os.pathsep}{other}")  # KUBECONFIG list


def test_a_symlink_out_of_the_org_directory_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("ORG_FILE_ROOT", str(tmp_path / "orgs"))
    (tmp_path / "orgs" / "org-a").mkdir(parents=True)
    secret = tmp_path / "platform-kubeconfig"
    secret.write_text("x")
    link = tmp_path / "orgs" / "org-a" / "kubeconfig"
    link.symlink_to(secret)
    assert ob.file_path_problem("org-a", str(link))


@pytest.mark.parametrize("org_id", ["..", "../orgs-other", "."])
def test_an_org_id_cannot_climb_out_of_org_file_root(tmp_path, monkeypatch, org_id):
    monkeypatch.setenv("ORG_FILE_ROOT", str(tmp_path / "orgs"))
    (tmp_path / "orgs").mkdir()
    assert ob.file_path_problem(org_id, str(tmp_path / "orgs" / "x"))


# ─── Saving ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("mode", ["strict", "warn", "off"])
def test_saving_refuses_outside_values_in_every_validation_mode(store, dns, monkeypatch, mode):
    monkeypatch.setenv("CREDENTIAL_VALIDATION", mode)
    with pytest.raises(CredentialValidationError) as raised:
        store.save("org-a", {"PROMETHEUS_URL": "http://169.254.169.254/", "KUBECONFIG": "/root/.kube/config"})
    assert set(raised.value.errors) == {"PROMETHEUS_URL", "KUBECONFIG"}
    assert "169.254" not in str(raised.value)  # reasons never echo the value
    assert store.get("org-a") == {}


def test_update_is_checked_too(store, dns):
    store.save("org-a", {"GRAFANA_URL": "https://8.8.8.8"})
    with pytest.raises(CredentialValidationError):
        store.update("org-a", {"GRAFANA_URL": "http://127.0.0.1:3000"})
    assert store.get("org-a")["GRAFANA_URL"] == "https://8.8.8.8"


# ─── Using ──────────────────────────────────────────────────────────────────


def test_values_stored_before_the_check_are_dropped_when_used(store, dns):
    # Written straight to storage, as by a release without this check.
    store.storage.put_json(
        store._config_key("org-a"),
        {"PROMETHEUS_URL": "http://169.254.169.254/", "KUBECONFIG": "/root/.kube/config", "JIRA_PROJECT_KEY": "OPS"},
    )
    resolved = resolve_org_credentials("org-a", store)
    assert resolved == {"JIRA_PROJECT_KEY": "OPS"}


def test_a_hostname_that_moves_to_a_private_address_is_dropped_when_used(store, dns):
    dns["grafana.example.com"] = PUBLIC
    store.save("org-a", {"GRAFANA_URL": "https://grafana.example.com"})
    ob._resolved.clear()
    dns["grafana.example.com"] = "10.0.0.7"
    assert "GRAFANA_URL" not in resolve_org_credentials("org-a", store)


def test_the_operators_environment_is_not_checked(store, dns, monkeypatch):
    monkeypatch.setenv("ORG_ID", "org-a")
    monkeypatch.setenv("PROMETHEUS_URL", "http://127.0.0.1:9090")
    monkeypatch.setenv("KUBECONFIG", "/root/.kube/config")
    resolved = resolve_org_credentials("org-a", store)
    assert resolved["PROMETHEUS_URL"] == "http://127.0.0.1:9090"
    assert resolved["KUBECONFIG"] == "/root/.kube/config"


# ─── Platform ceilings ──────────────────────────────────────────────────────

# (platform AUTO_APPLY, MAX_ORG_AUTO_APPLY, may an org turn auto-apply on?)
CEILINGS = [
    (None, None, False),
    ("false", None, False),
    ("true", None, True),
    ("false", "true", True),
    ("true", "false", False),
    ("false", "false", False),
    ("true", "true", True),
    ("true", "maybe", False),  # an unparseable ceiling is off
    ("yes", None, False),  # only "true" is on, but some readers take yes and 1 as on
    ("1", "false", False),
]
TURNED_ON = ["true", "TRUE", "yes", "1"]


def _platform(monkeypatch, auto_apply, ceiling):
    for key, value in (("AUTO_APPLY", auto_apply), ("MAX_ORG_AUTO_APPLY", ceiling)):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)


ON = ("true", "1", "yes")  # every reading of AUTO_APPLY in the code


def _auto_apply_seen(settings):
    """The AUTO_APPLY a run with these org settings reads (the settings may hold secrets: never print them)."""
    with env_overlay(settings):
        return os.getenv("AUTO_APPLY", "false").lower()


@pytest.mark.parametrize("mode", ["strict", "warn", "off"])
@pytest.mark.parametrize("auto_apply,ceiling,allowed", CEILINGS)
def test_an_org_can_turn_auto_apply_on_only_under_the_ceiling(store, monkeypatch, mode, auto_apply, ceiling, allowed):
    _platform(monkeypatch, auto_apply, ceiling)
    monkeypatch.setenv("CREDENTIAL_VALIDATION", mode)
    if allowed:
        store.save("org-a", {"AUTO_APPLY": "true"})
        assert store.get("org-a") == {"AUTO_APPLY": "true"}
        return
    for value in TURNED_ON if mode == "off" else ["true"]:
        with pytest.raises(CredentialValidationError) as raised:
            store.update("org-a", {"AUTO_APPLY": value})
        assert set(raised.value.errors) == {"AUTO_APPLY"}, raised.value.errors
        assert "MAX_ORG_AUTO_APPLY" in raised.value.errors["AUTO_APPLY"]
        assert store.get("org-a") == {}


@pytest.mark.parametrize("off", ["false", "False"])
@pytest.mark.parametrize("auto_apply,ceiling,allowed", CEILINGS)
def test_an_org_can_always_turn_auto_apply_off(store, monkeypatch, auto_apply, ceiling, allowed, off):
    _platform(monkeypatch, auto_apply, ceiling)
    store.save("org-a", {"AUTO_APPLY": off})
    seen = _auto_apply_seen(resolve_org_credentials("org-a", store))
    assert seen not in ON


@pytest.mark.parametrize("dedicated", [False, True])
@pytest.mark.parametrize("stored", [None, *TURNED_ON])
@pytest.mark.parametrize("auto_apply,ceiling,allowed", CEILINGS)
def test_a_run_never_auto_applies_above_the_ceiling(
    store, monkeypatch, auto_apply, ceiling, allowed, stored, dedicated
):
    _platform(monkeypatch, auto_apply, ceiling)
    if dedicated:  # one process per org: the operator's environment is the org's too
        monkeypatch.setenv("ORG_ID", "org-a")
    else:
        monkeypatch.delenv("ORG_ID", raising=False)
    # Written straight to storage, as by a release without this check.
    store.storage.put_json(store._config_key("org-a"), {} if stored is None else {"AUTO_APPLY": stored})
    seen = _auto_apply_seen(resolve_org_credentials("org-a", store))
    if not allowed:
        assert seen not in ON
    elif stored == "true":
        assert seen == "true"  # an org may opt in under the ceiling
    elif stored is None:
        assert (seen in ON) == (auto_apply == "true")


def test_an_org_cannot_raise_the_ceiling_itself(store, monkeypatch):
    _platform(monkeypatch, "false", None)
    # MAX_ORG_AUTO_APPLY is not an org key; a blob written straight to storage still holds it.
    store.storage.put_json(store._config_key("org-a"), {"MAX_ORG_AUTO_APPLY": "true", "AUTO_APPLY": "true"})
    store.storage.put_json(store._config_key("org-b"), {"AUTO_APPLY": "true"})
    outer = resolve_org_credentials("org-a", store)
    seen = _auto_apply_seen(outer)
    assert seen not in ON
    with env_overlay(outer):  # a scope for org-b opened inside org-a's
        inner = resolve_org_credentials("org-b", store)
        with pytest.raises(CredentialValidationError):
            store.update("org-b", {"AUTO_APPLY": "true"})
    seen = _auto_apply_seen({**outer, **inner})
    assert seen not in ON


@pytest.mark.asyncio
# "yes" can be stored with CREDENTIAL_VALIDATION=warn or off, and is off: only "true" turns auto-apply on.
@pytest.mark.parametrize("stored", [None, "true", "false", "yes"])
@pytest.mark.parametrize("auto_apply,ceiling,allowed", CEILINGS)
async def test_the_executor_gate_follows_the_orgs_effective_auto_apply(
    store, monkeypatch, auto_apply, ceiling, allowed, stored
):
    from services.org_context import org_credentials
    from tools.executor import SafeExecutor

    _platform(monkeypatch, auto_apply, ceiling)
    monkeypatch.delenv("ORG_ID", raising=False)
    monkeypatch.delenv("AGENT_EMERGENCY_STOP", raising=False)
    executor = SafeExecutor()  # built once at start-up, outside any org scope, as the agent does
    ran = []

    async def fake_exec(command, host=None):
        ran.append(command)
        return {"success": True}

    monkeypatch.setattr(executor, "_exec", fake_exec)
    store.storage.put_json(store._config_key("org-a"), {} if stored is None else {"AUTO_APPLY": stored})
    with org_credentials("org-a", store):
        result = await executor.run_safe("systemctl restart nginx")
    effective = allowed and (stored == "true" if stored is not None else auto_apply == "true")
    if effective:
        assert ran == ["systemctl restart nginx"]  # an org may opt in under the ceiling
    else:
        assert ran == [], "an allowed command ran without approval while the org's AUTO_APPLY is off"
        assert result.get("requires_approval") is True


def _incident_harness(monkeypatch, store, outcome):
    from unittest.mock import AsyncMock, MagicMock

    from api import server

    agent = MagicMock()
    if outcome == "resolved":
        agent.run = AsyncMock(return_value={"resolved": True})
    else:
        agent.run = AsyncMock(side_effect=RuntimeError("boom"))
    incidents = MagicMock()
    monkeypatch.setattr(server, "org_config", store)
    monkeypatch.setattr(server, "agent", agent)
    monkeypatch.setattr(server, "incident_store", incidents)
    monkeypatch.setattr(server, "incident_queue", MagicMock())
    monkeypatch.setattr(server, "notifier", AsyncMock())
    return server, agent, incidents


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["resolved", "failed"])
@pytest.mark.parametrize(
    "platform,acme,other,expected",
    [
        ("false", "true", None, {"value": False, "source": "platform", "ceiling": False}),
        ("true", "false", "true", {"value": False, "source": "org", "ceiling": True}),
    ],
)
async def test_the_incident_record_says_whether_auto_apply_was_on_and_why(
    store, monkeypatch, outcome, platform, acme, other, expected
):
    from datetime import datetime, timezone

    _platform(monkeypatch, platform, None)
    monkeypatch.setenv("ORG_ID", "other")  # the record is the incident's org's, not the process's
    store.storage.put_json(store._config_key("acme"), {"AUTO_APPLY": acme})
    if other is not None:
        store.storage.put_json(store._config_key("other"), {"AUTO_APPLY": other})
    server, _, incidents = _incident_harness(monkeypatch, store, outcome)

    await server._process_incident_with_org_creds(
        {}, "INC-CEILING", "acme", {"type": "k8s"}, datetime.now(timezone.utc)
    )
    audit = incidents.save_audit.call_args.args[2]
    assert audit.get("auto_apply_effective") == expected


@pytest.mark.asyncio
async def test_an_unreadable_org_config_never_fails_the_incident(store, monkeypatch):
    from datetime import datetime, timezone

    server, agent, incidents = _incident_harness(monkeypatch, store, "resolved")

    def unreadable(org_id):
        raise ValueError("cannot decrypt")

    monkeypatch.setattr(store, "get", unreadable)
    await server._process_incident_with_org_creds(
        {}, "INC-UNREADABLE", "acme", {"type": "k8s"}, datetime.now(timezone.utc)
    )
    assert agent.run.await_count == 1
    server.incident_queue.mark_completed.assert_called_once()
    server.incident_queue.mark_failed.assert_not_called()
    audit = incidents.save_audit.call_args.args[2]
    assert "auto_apply_effective" in audit and audit["auto_apply_effective"] is None
