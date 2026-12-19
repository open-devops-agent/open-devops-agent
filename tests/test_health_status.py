"""/health reveals nothing; runtime status needs a token (#225)."""
import pytest
from fastapi.testclient import TestClient

from api import server

SENSITIVE = ("auto_apply", "emergency_stop", "storage_provider", "org_id", "queue_worker")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("API_ADMIN_TOKEN", "platform-admin")
    monkeypatch.setenv("API_ORG_TOKENS", "acme:viewer=acme-viewer,contoso:viewer=contoso-viewer")
    monkeypatch.setenv("ORG_ID", "acme")
    monkeypatch.setenv("AUTO_APPLY", "true")
    monkeypatch.delenv("API_AUTH_DISABLED", raising=False)
    monkeypatch.delenv("ALLOWED_IPS", raising=False)
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    return TestClient(server.app, raise_server_exceptions=False)


def test_health_is_minimal_and_unauthenticated(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert not any(key in response.text for key in SENSITIVE)


def test_status_requires_a_token(client):
    assert client.get("/status").status_code == 401


def test_status_with_viewer_token(client):
    body = client.get("/status", headers={"Authorization": "Bearer acme-viewer"}).json()
    assert body["auto_apply"] == "true" and body["org_id"] == "acme"
    assert set(SENSITIVE) <= set(body)


def test_status_is_org_scoped(client):
    assert client.get("/status", headers={"Authorization": "Bearer contoso-viewer"}).status_code == 403
    ok = client.get("/status?org_id=contoso", headers={"Authorization": "Bearer contoso-viewer"})
    assert ok.status_code == 200 and ok.json()["org_id"] == "contoso"


def test_admin_token_reads_any_org_status(client):
    assert client.get("/status?org_id=contoso", headers={"Authorization": "Bearer platform-admin"}).status_code == 200


@pytest.mark.parametrize(
    "platform,ceiling,stored,expected",
    [
        ("true", "false", "true", {"value": False, "source": "platform", "ceiling": False}),
        ("true", "false", None, {"value": False, "source": "platform", "ceiling": False}),
        ("false", "true", "true", {"value": True, "source": "org", "ceiling": True}),
        ("true", None, "false", {"value": False, "source": "org", "ceiling": True}),
        ("true", None, None, {"value": True, "source": "platform", "ceiling": True}),
    ],
)
def test_status_shows_the_orgs_effective_auto_apply_and_why(client, monkeypatch, platform, ceiling, stored, expected):
    from services.org_config import OrgConfig
    from storage.memory_storage import MemoryStorage

    monkeypatch.setenv("AUTO_APPLY", platform)
    if ceiling is None:
        monkeypatch.delenv("MAX_ORG_AUTO_APPLY", raising=False)
    else:
        monkeypatch.setenv("MAX_ORG_AUTO_APPLY", ceiling)
    store = OrgConfig(storage=MemoryStorage())
    store.storage.put_json(store._config_key("acme"), {} if stored is None else {"AUTO_APPLY": stored})
    monkeypatch.setattr(server, "org_config", store)
    body = client.get("/status", headers={"Authorization": "Bearer acme-viewer"}).json()
    assert body.get("auto_apply_effective") == expected


def test_status_reads_the_requested_orgs_config(client, monkeypatch):
    from services.org_config import OrgConfig
    from storage.memory_storage import MemoryStorage

    monkeypatch.setenv("AUTO_APPLY", "true")
    monkeypatch.delenv("MAX_ORG_AUTO_APPLY", raising=False)
    store = OrgConfig(storage=MemoryStorage())
    store.storage.put_json(store._config_key("acme"), {"AUTO_APPLY": "true"})
    store.storage.put_json(store._config_key("contoso"), {"AUTO_APPLY": "false"})
    monkeypatch.setattr(server, "org_config", store)
    body = client.get("/status?org_id=contoso", headers={"Authorization": "Bearer platform-admin"}).json()
    assert body.get("auto_apply_effective") == {"value": False, "source": "org", "ceiling": True}


def test_status_survives_an_unreadable_org_config(client, monkeypatch):
    from services.org_config import OrgConfig
    from storage.memory_storage import MemoryStorage

    store = OrgConfig(storage=MemoryStorage())

    def unreadable(org_id):
        raise ValueError("cannot decrypt")

    monkeypatch.setattr(store, "get", unreadable)
    monkeypatch.setattr(server, "org_config", store)
    response = client.get("/status", headers={"Authorization": "Bearer acme-viewer"})
    assert response.status_code == 200
    body = response.json()
    assert "auto_apply_effective" in body and body["auto_apply_effective"] is None
    assert body["emergency_stop"] is False
