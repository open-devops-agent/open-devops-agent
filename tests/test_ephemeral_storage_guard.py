"""In-memory storage warns at startup and is refused in production unless allowed (#196)."""
from __future__ import annotations

import asyncio
import os

os.environ.setdefault("ANTHROPIC_API_KEY", "dummy-test-key")

import pytest
from structlog.testing import capture_logs

from api import server
from storage.memory_storage import MemoryStorage


@pytest.fixture
def clean_env(monkeypatch):
    for var in ("ENVIRONMENT", "ALLOW_EPHEMERAL_STORAGE"):
        monkeypatch.delenv(var, raising=False)


def start_server(monkeypatch, storage) -> list:
    """Run the real startup path once and return the warnings it logged."""
    monkeypatch.setattr(server, "acquire_background_worker_lock", lambda: object())
    monkeypatch.setattr(server, "release_background_worker_lock", lambda handle: None)
    monkeypatch.setattr(server.incident_queue, "adopt_legacy_reviews", lambda: None)
    monkeypatch.setattr(server.incident_store, "storage", storage)
    monkeypatch.setattr(server, "_queue_worker_loop", lambda: asyncio.sleep(0))
    monkeypatch.setattr(server, "_retention_loop", lambda: asyncio.sleep(0))
    monkeypatch.setattr(server, "_containment_loop", lambda: asyncio.sleep(0))

    async def run():
        async with server.lifespan(server.app):
            pass

    with capture_logs() as logs:
        asyncio.run(run())
    return [entry["event"] for entry in logs if entry["log_level"] == "warning"]


def _storage_warnings(warnings: list) -> list:
    return [w for w in warnings if "lost on restart" in w]


def test_production_refuses_to_start_on_memory_storage(clean_env, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    with pytest.raises(RuntimeError, match="ALLOW_EPHEMERAL_STORAGE"):
        start_server(monkeypatch, MemoryStorage())


def test_production_starts_on_memory_storage_when_allowed_and_warns(clean_env, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ALLOW_EPHEMERAL_STORAGE", "true")
    assert len(_storage_warnings(start_server(monkeypatch, MemoryStorage()))) == 1


def test_development_starts_on_memory_storage_and_warns(clean_env, monkeypatch):
    assert len(_storage_warnings(start_server(monkeypatch, MemoryStorage()))) == 1


def test_production_starts_on_local_storage_without_the_warning(clean_env, monkeypatch, tmp_path):
    from storage.local_storage import LocalStorage

    monkeypatch.setenv("ENVIRONMENT", "production")
    assert _storage_warnings(start_server(monkeypatch, LocalStorage(root=str(tmp_path)))) == []


@pytest.mark.parametrize(
    "environment, flag, refused",
    [
        (None, None, False),
        ("development", None, False),
        ("staging", "false", False),
        ("production", None, True),
        ("Production ", None, True),
        ("production", "", True),
        ("production", "false", True),
        ("production", "no", True),
        ("production", "true", False),
        ("production", "TRUE", False),
        ("production", "1", False),
        ("production", "yes", False),
        ("production", " yes ", False),
    ],
)
def test_memory_storage_warns_everywhere_and_is_refused_only_in_production(
    clean_env, monkeypatch, environment, flag, refused
):
    if environment is not None:
        monkeypatch.setenv("ENVIRONMENT", environment)
    if flag is not None:
        monkeypatch.setenv("ALLOW_EPHEMERAL_STORAGE", flag)
    failure = None
    with capture_logs() as logs:
        try:
            server._ensure_storage_is_persistent(MemoryStorage())
        except RuntimeError as error:
            failure = error
    assert (failure is not None) is refused
    warnings = [entry["event"] for entry in logs if entry["log_level"] == "warning"]
    assert len(_storage_warnings(warnings)) == 1


@pytest.mark.parametrize("flag", [None, "true"])
def test_persistent_storage_neither_warns_nor_refuses_in_production(clean_env, monkeypatch, flag):
    monkeypatch.setenv("ENVIRONMENT", "production")
    if flag is not None:
        monkeypatch.setenv("ALLOW_EPHEMERAL_STORAGE", flag)
    shared = object()  # any non-memory provider (local, S3, GCS, Azure, MinIO)
    with capture_logs() as logs:
        server._ensure_storage_is_persistent(shared)
    assert [entry for entry in logs if entry["log_level"] == "warning"] == []
