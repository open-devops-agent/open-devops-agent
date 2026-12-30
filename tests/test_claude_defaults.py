"""Current Claude default, refusal fallbacks, early stops and the signed incident simulator."""
import importlib.util
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("ANTHROPIC_API_KEY", "dummy-test-key")

import pytest

from agent import llm
from agent.llm import (
    CLAUDE_MAX_TOKENS,
    DEFAULT_CLAUDE_MODEL,
    REFUSAL_FALLBACK_BETA,
    AnthropicProvider,
    LLMTransientError,
    ProviderConfig,
    resolve_config,
)

REQUEST = dict(system="sys", messages=[{"role": "user", "content": "hi"}], tools=[], max_tokens=CLAUDE_MAX_TOKENS)


@pytest.fixture
def no_model_env(monkeypatch):
    for name in ("LLM_PROVIDER", "LLM_MODEL", "CLAUDE_MODEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")


def provider(model):
    with patch("anthropic.Anthropic") as client:
        made = AnthropicProvider(ProviderConfig("anthropic", model, "sk-ant-test", "", ""))
    return made, client.return_value


def test_the_default_is_a_current_model(no_model_env):
    assert DEFAULT_CLAUDE_MODEL == "claude-opus-5-6"
    assert resolve_config().model == "claude-opus-5-6"


def test_the_retired_model_is_not_the_default_anywhere():
    root = Path(__file__).resolve().parent.parent
    for path in ("agent/llm.py", "agent/core.py", ".env.example"):
        text = (root / path).read_text()
        assert 'DEFAULT_CLAUDE_MODEL = "claude-sonnet-4-20250514"' not in text
        assert "CLAUDE_MODEL=claude-sonnet-4-20250514" not in text
        assert 'os.getenv("CLAUDE_MODEL", "claude-sonnet-4-20250514")' not in text


def test_max_tokens_leaves_room_for_thinking():
    assert CLAUDE_MAX_TOKENS >= 16000


@pytest.mark.parametrize("model", sorted(llm.REFUSAL_FALLBACK_MODELS))
def test_current_models_send_refusal_fallbacks(model):
    made, client = provider(model)
    made.create(**REQUEST)
    client.messages.create.assert_not_called()
    kwargs = client.beta.messages.create.call_args.kwargs
    assert kwargs["betas"] == [REFUSAL_FALLBACK_BETA]
    assert kwargs["fallbacks"] == "default"
    assert kwargs["model"] == model and kwargs["max_tokens"] == CLAUDE_MAX_TOKENS
    assert kwargs["messages"] == REQUEST["messages"] and kwargs["tools"] == []


@pytest.mark.parametrize("model", ["claude-haiku-4-5", "claude-sonnet-4-6", "claude-opus-4-8", "my-proxy-model"])
def test_other_models_send_a_plain_request(model):
    made, client = provider(model)
    made.create(**REQUEST)
    client.beta.messages.create.assert_not_called()
    kwargs = client.messages.create.call_args.kwargs
    assert "fallbacks" not in kwargs and "betas" not in kwargs
    assert kwargs["model"] == model


def test_transient_errors_are_retryable_on_the_fallback_path():
    import anthropic

    made, client = provider("claude-opus-5-6")
    made._anthropic = anthropic
    client.beta.messages.create.side_effect = anthropic.APIConnectionError(request=MagicMock())
    with pytest.raises(LLMTransientError):
        made.create(**REQUEST)


@pytest.mark.asyncio
@pytest.mark.parametrize("stop_reason", ["refusal", "max_tokens"])
async def test_an_early_stop_is_reported_as_such(stop_reason):
    from agent.core import DevOpsAgent

    stopped = MagicMock(stop_reason=stop_reason)
    stopped.content = []
    with patch("anthropic.Anthropic") as client:
        client.return_value.messages.create.return_value = stopped
        agent = DevOpsAgent()
        agent.notifier.send_message = MagicMock()
        result = await agent.run({"type": "unknown_type"}, incident_id=f"INC-STOP-{stop_reason}", resume=False)
    assert result["resolved"] is False
    assert f"stop_reason: {stop_reason}" in result["diagnosis"]
    assert "Max steps" not in result["diagnosis"]


def _simulator():
    path = Path(__file__).resolve().parent.parent / "scripts" / "simulate_incident.py"
    spec = importlib.util.spec_from_file_location("simulate_incident", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_simulator_signs_what_the_server_verifies(monkeypatch):
    from api.webhook_auth import verify_signed_payload

    monkeypatch.setenv("WEBHOOK_SECRET", "local-test-secret")
    simulator = _simulator()
    body = json.dumps(simulator.INCIDENTS["k8s"]).encode()
    headers = simulator.signed_headers(body)
    assert verify_signed_payload(
        body, headers["X-Webhook-Signature"], "local-test-secret", headers["X-Webhook-Timestamp"]
    )
    assert not verify_signed_payload(
        body + b" ", headers["X-Webhook-Signature"], "local-test-secret", headers["X-Webhook-Timestamp"]
    )


def test_the_simulator_sends_unsigned_without_a_secret(monkeypatch):
    monkeypatch.delenv("WEBHOOK_SECRET", raising=False)
    assert _simulator().signed_headers(b"{}") == {}


def test_the_simulated_k8s_incident_uses_an_allowed_namespace():
    from tools.k8s_tools import ALLOWED_NAMESPACES

    assert _simulator().INCIDENTS["k8s"]["namespace"] in ALLOWED_NAMESPACES
