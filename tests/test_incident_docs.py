"""Incident documentation is rendered in memory and stored with the incident's logs (#19), then read back (#198)."""
import asyncio
import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from devops_mcp.server import create_mcp_server
from services.incident_store import IncidentStore
from storage.memory_storage import MemoryStorage
from tools.documentation_generator import render_incident_docs

CONTEXT = {"type": "k8s", "alertname": "PodCrashLooping", "severity": "critical", "source": "alertmanager"}
RESULT = {
    "resolved": True,
    "issue_type": "k8s",
    "diagnosis": "api pod OOMKilled: memory limit 256Mi is below the working set.",
    "fix_applied": True,
    "actions": [
        {"tool": "get_k8s_context", "input": {"namespace": "prod"}, "result": {"pods": []}},
        {"tool": "run_command", "input": {"command": "kubectl rollout restart deployment/api -n prod"},
         "result": {"executed": True, "success": True}},
        {"tool": "run_command", "input": {"command": "kubectl delete ns prod"},
         "result": {"permanently_blocked": True}},
    ],
    "suggested_fixes": [{"title": "Raise memory limit", "description": "Set limit to 512Mi",
                         "commands": ["kubectl set resources deployment/api --limits=memory=512Mi -n prod"],
                         "verification_steps": ["Pod stays Running for 10 minutes"]}],
    "verification": {"verified": True},
}


def test_renders_three_documents_from_the_real_run():
    docs = render_incident_docs("inc-1", CONTEXT, RESULT)
    assert set(docs) == {"postmortem.md", "runbook.md", "kb.md"}
    pm = docs["postmortem.md"]
    assert "PodCrashLooping" in pm and "OOMKilled" in pm and "Resolved" in pm
    assert "kubectl rollout restart deployment/api -n prod" in pm
    assert "kubectl delete ns prod" not in pm  # only commands that actually executed
    assert "Automatic verification passed" in pm
    assert "--limits=memory=512Mi" in docs["runbook.md"]
    assert "Pod stays Running for 10 minutes" in docs["runbook.md"]
    assert "kubectl rollout undo" in docs["runbook.md"]


def test_handles_a_sparse_failed_result():
    docs = render_incident_docs("inc-2", {"type": "server"}, {"resolved": False})
    assert "Unresolved" in docs["postmortem.md"]
    assert "No diagnosis recorded" in docs["kb.md"]


def test_security_findings_are_called_out():
    result = {**RESULT, "issue_type": "security", "resolved": False,
              "threat_findings": [{"rule": "crypto_mining", "severity": "critical", "mitre_technique": "T1496"}]}
    pm = render_incident_docs("inc-3", CONTEXT, result)["postmortem.md"]
    assert "crypto_mining (critical, T1496)" in pm and "preserve evidence" in pm


def test_save_document_stores_scrubbed_markdown_under_incident_logs():
    storage = MemoryStorage()
    store = IncidentStore(storage=storage)
    key = store.save_document("acme", "inc-1", "postmortem.md", "contact ops@example.com\n")
    assert key == storage.log_key("acme", "inc-1", "postmortem.md")
    assert "/logs/" in key and key.endswith("/inc-1/postmortem.md")
    assert "ops@example.com" not in storage.get_bytes(key).decode()


def _patched_server(monkeypatch, env):
    import api.server as server
    store = MagicMock()
    monkeypatch.setattr(server, "incident_store", store)
    if env is None:
        monkeypatch.delenv("AUTO_DOCUMENTATION", raising=False)
    else:
        monkeypatch.setenv("AUTO_DOCUMENTATION", env)
    return server, store


def test_server_saves_docs_by_default(monkeypatch):
    server, store = _patched_server(monkeypatch, None)
    server._save_incident_docs("acme", "inc-1", CONTEXT, RESULT)
    saved = [c.args[2] for c in store.save_document.call_args_list]
    assert saved == ["postmortem.md", "runbook.md", "kb.md"]


def test_server_respects_flag_and_skips_code_review(monkeypatch):
    server, store = _patched_server(monkeypatch, "false")
    server._save_incident_docs("acme", "inc-1", CONTEXT, RESULT)
    monkeypatch.setenv("AUTO_DOCUMENTATION", "true")
    server._save_incident_docs("acme", "inc-2", {"type": "code_review"}, {"issue_type": "code_review"})
    store.save_document.assert_not_called()


def test_storage_failure_never_breaks_the_incident(monkeypatch):
    server, store = _patched_server(monkeypatch, "true")
    store.save_document.side_effect = RuntimeError("bucket gone")
    server._save_incident_docs("acme", "inc-1", CONTEXT, RESULT)  # must not raise


ACME, GLOBEX = ({"Authorization": f"Bearer {org}-viewer"} for org in ("acme", "globex"))
NAMES = ["kb.md", "postmortem.md", "runbook.md"]


@pytest.fixture
def store(monkeypatch):
    """The server's store, with viewer tokens for acme and globex."""
    import api.server as server

    store = IncidentStore(storage=MemoryStorage())
    monkeypatch.setattr(server, "incident_store", store)
    for name in ("API_ADMIN_TOKEN", "API_AUTH_DISABLED", "AUTO_DOCUMENTATION", "PUBLIC_BASE_URL", "MCP_ORG_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("API_ORG_TOKENS", "acme:viewer=acme-viewer,globex:viewer=globex-viewer")
    return store


@pytest.fixture
def client(store):
    import api.server as server

    return TestClient(server.app)


def write_docs(store, org_id, incident_id, year, month, text="# Doc"):
    """The documents of an incident that completed in that month, beside its other logs."""
    folder = f"{org_id}/logs/{year}/{month:02d}/{incident_id}"
    for name in NAMES:
        store.storage.put_bytes(f"{folder}/{name}", f"{text} {name}".encode())
    store.storage.put_json(f"{folder}/conversation.json", [])


def test_a_viewer_lists_and_reads_the_docs_without_knowing_the_month(store, client):
    now = datetime.now(timezone.utc)
    write_docs(store, "acme", "inc-1", now.year - 1, 11, "caf\u00e9")

    listed = client.get("/orgs/acme/incidents/inc-1/docs", headers=ACME)
    assert listed.json() == {"org_id": "acme", "incident_id": "inc-1", "docs": NAMES}

    doc = client.get("/orgs/acme/incidents/inc-1/docs/postmortem.md", headers=ACME)
    assert doc.status_code == 200 and doc.text == "caf\u00e9 postmortem.md"
    assert doc.headers["content-type"] == "text/markdown; charset=utf-8"
    assert doc.headers["x-content-type-options"] == "nosniff"


def test_an_incident_documented_twice_gives_its_latest_docs(store):
    write_docs(store, "acme", "inc-1", 2026, 12, "new")
    write_docs(store, "acme", "inc-1", 2026, 9, "old")
    assert store.get_document("acme", "inc-1", "runbook.md") == "new runbook.md"


def test_docs_stay_within_their_org_and_incident(store, client):
    write_docs(store, "acme", "inc-1", 2026, 11)
    write_docs(store, "acme", "team/inc-2", 2026, 11)

    assert client.get("/orgs/acme/incidents/inc-1/docs", headers=GLOBEX).status_code == 403
    assert client.get("/orgs/globex/incidents/inc-1/docs", headers=GLOBEX).status_code == 404
    for incident_id in ("inc", "inc-10", "inc-2", "INC-1", "11%2Finc-1", "..%2Finc-1"):
        assert client.get(f"/orgs/acme/incidents/{incident_id}/docs", headers=ACME).status_code == 404, incident_id
    assert client.get("/orgs/acme/incidents/team%2Finc-2/docs", headers=ACME).json()["docs"] == NAMES


@pytest.mark.parametrize("name", ["conversation.json", "missing.md", "..%2Finc-2%2Fkb.md"])
def test_only_the_documents_can_be_read(store, client, name):
    write_docs(store, "acme", "inc-1", 2026, 11)
    write_docs(store, "acme", "inc-2", 2026, 11)
    assert client.get(f"/orgs/acme/incidents/inc-1/docs/{name}", headers=ACME).status_code == 404


def test_the_mcp_tool_returns_every_doc(store, monkeypatch):
    monkeypatch.setattr("devops_mcp.server.IncidentStore", lambda: store)
    mcp = create_mcp_server(host="127.0.0.1", port=8090)
    write_docs(store, "acme", "inc-1", 2026, 11)

    def call(**arguments):
        result = asyncio.run(mcp.call_tool("get_incident_docs", arguments))
        content = result[0] if isinstance(result, tuple) else result
        return json.loads(content[0].text)

    found = {"org_id": "acme", "incident_id": "inc-1"}
    assert call(**found) == {**found, "docs": {name: f"# Doc {name}" for name in NAMES}}
    other = {"org_id": "globex", "incident_id": "inc-1"}
    assert call(**other) == {**other, "error": "No documents found for this incident"}


@pytest.fixture
def resolve(store, monkeypatch):
    """Handle an incident to its end and return the Slack blocks of its resolution message."""
    import api.server as server
    import tools.notify as notify

    posted = []

    class SlackClient:
        def __init__(self, **_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def post(self, _url, json):
            posted.append(json)
            return MagicMock(is_success=True)

    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setattr(notify.httpx, "AsyncClient", SlackClient)
    monkeypatch.setattr(server, "incident_queue", MagicMock())
    monkeypatch.setattr(server.agent, "run", AsyncMock(return_value=RESULT))
    decision = MagicMock(should_escalate=False, duration_minutes=1, reasons=[])
    monkeypatch.setattr(server.escalation_service, "evaluate", MagicMock(return_value=decision))

    def run(incident_id="inc-1", org_id="acme"):
        posted.clear()
        entry = {"incident_id": incident_id, "org_id": org_id, "context": dict(CONTEXT)}
        asyncio.run(server.process_incident(entry))
        [payload] = posted
        return payload["blocks"]

    return run


def links(blocks):
    return [b["text"]["text"] for b in blocks if b["type"] == "section" and "|Postmortem>" in b["text"]["text"]]


def test_the_resolution_message_links_the_postmortem_that_the_api_serves(client, resolve, monkeypatch):
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://agent.example.com/base/")
    [link] = links(resolve("team/inc 1|<b>&"))
    url = link[1:].partition("|")[0]
    assert url == "https://agent.example.com/base/orgs/acme/incidents/team%2Finc%201%7C%3Cb%3E%26/docs/postmortem.md"
    served = client.get(url.removeprefix("https://agent.example.com/base"), headers=ACME)
    assert served.status_code == 200 and "OOMKilled" in served.text


def test_no_link_without_a_base_url_or_without_docs(store, resolve, monkeypatch):
    assert links(resolve()) == []
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://agent.example.com")
    monkeypatch.setenv("AUTO_DOCUMENTATION", "false")
    assert links(resolve()) == []
    monkeypatch.setenv("AUTO_DOCUMENTATION", "true")
    monkeypatch.setattr(store, "save_document", MagicMock(side_effect=RuntimeError("bucket gone")))
    assert links(resolve()) == []


@pytest.mark.parametrize("incident_id", ["ops@example.com", "x" * 3000])
def test_a_link_that_would_show_a_redacted_id_or_be_refused_is_left_out(resolve, monkeypatch, incident_id):
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://agent.example.com")
    blocks = resolve(incident_id)
    assert links(blocks) == []
    assert "ops@example.com" not in json.dumps(blocks) and "ops%40example.com" not in json.dumps(blocks)
