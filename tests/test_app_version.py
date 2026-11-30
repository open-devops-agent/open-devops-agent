"""The API reports the release it runs, not a hard-coded string (#199)."""
import re
from importlib.metadata import PackageNotFoundError
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import server

ROOT = Path(__file__).resolve().parents[1]


def _project_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    return re.search(r'^version\s*=\s*"([^"]+)"', text, re.M).group(1)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("API_ORG_TOKENS", "acme:viewer=acme-viewer")
    monkeypatch.setenv("ORG_ID", "acme")
    monkeypatch.delenv("API_AUTH_DISABLED", raising=False)
    monkeypatch.delenv("ALLOWED_IPS", raising=False)
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    return TestClient(server.app, raise_server_exceptions=False)


def test_version_matches_pyproject_everywhere(client):
    expected = _project_version()
    assert server.app.version == expected
    assert client.get("/openapi.json").json()["info"]["version"] == expected
    status = client.get("/status", headers={"Authorization": "Bearer acme-viewer"}).json()
    assert status["version"] == expected


def test_health_still_reveals_no_version(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_source_checkout_wins_over_a_stale_install(monkeypatch):
    monkeypatch.setattr(server, "version", lambda name: "0.1.0")
    assert server._app_version() == _project_version()


def test_installed_metadata_used_without_a_source_checkout(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "_source_version", lambda path: None)
    monkeypatch.setattr(server, "version", lambda name: "9.8.7")
    assert server._app_version() == "9.8.7"


def test_unknown_when_nothing_is_found(monkeypatch):
    monkeypatch.setattr(server, "_source_version", lambda path: None)

    def missing(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr(server, "version", missing)
    assert server._app_version() == "0.0.0+unknown"


def test_lookup_errors_never_stop_startup(monkeypatch):
    def broken(path):
        raise ValueError("corrupt pyproject")

    monkeypatch.setattr(server, "_source_version", broken)
    assert server._app_version() == "0.0.0+unknown"


def test_source_version_ignores_other_projects(tmp_path):
    other = tmp_path / "pyproject.toml"
    other.write_text('[project]\nname = "something-else"\nversion = "3.0.0"\n')
    assert server._source_version(other) is None
    assert server._source_version(tmp_path / "missing.toml") is None


def test_source_version_reads_only_the_project_table(tmp_path):
    file = tmp_path / "pyproject.toml"
    file.write_text(
        '[tool.other]\nversion = "0.0.1"\n\n'
        "[project]\nname = 'devops-ai-agent'  # the package\nversion = \"2.4.6\"\n"
    )
    assert server._source_version(file) == "2.4.6"
