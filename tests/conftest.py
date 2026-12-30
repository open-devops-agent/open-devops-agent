"""Shared test fixtures."""
import sys

import pytest

from storage.memory_storage import MemoryStorage


@pytest.fixture(autouse=True)
def fresh_alert_dedupe(monkeypatch):
    """Give each test its own alert-dedupe markers.

    Several tests post the same alert payload; without this the shared
    in-memory storage would make later tests see them as repeat notifications.
    """
    server = sys.modules.get("api.server")
    if server is not None:
        monkeypatch.setattr(server.alert_deduper, "storage", MemoryStorage())


@pytest.fixture(autouse=True)
def fresh_delivery_ledger(monkeypatch):
    """Give each test its own webhook delivery markers (#194).

    Without this a test that replays a delivery id to prove the second one is
    dropped would see markers left by an earlier test, and the first send there
    would be reported as the duplicate.
    """
    server = sys.modules.get("api.server")
    if server is not None:
        monkeypatch.setattr(server.delivery_ledger, "storage", MemoryStorage())


@pytest.fixture(autouse=True)
def lenient_credential_validation(monkeypatch):
    """Most tests store placeholder keys ("gh-token", "default-gitlab"); validation
    is exercised on its own in test_credential_lifecycle.py, which sets strict mode."""
    monkeypatch.setenv("CREDENTIAL_VALIDATION", "off")


@pytest.fixture(autouse=True)
def plain_claude_model(monkeypatch):
    """Agent-loop tests mock ``anthropic.Anthropic().messages.create``. The default
    model sends through ``beta.messages.create`` with refusal fallbacks, which
    test_llm_providers.py covers on its own, so pin a model without them here."""
    monkeypatch.setenv("CLAUDE_MODEL", "claude-test-model")
