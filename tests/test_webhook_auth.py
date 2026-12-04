"""
Tests for webhook authentication on /webhook/alertmanager and /webhook/manual.

Mirrors the GitHub endpoint behaviour: HMAC-SHA256 over the raw request body,
header `X-Hub-Signature-256`, secret `WEBHOOK_SECRET`. With no secret configured
requests fail closed with 503 unless WEBHOOK_AUTH_DISABLED=true (#64).
"""

import hashlib
import hmac
import json
import os
import time

# DevOpsAgent is instantiated at import time and requires a key.
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy-test-key")

import pytest
from fastapi.testclient import TestClient

from api.server import app

SECRET = "test-webhook-secret"
SLACK_SECRET = "slack-secret"

# httpx ASCII-encodes str header values and would raise in the client before the
# request is sent, so the non-ASCII header has to be handed over as bytes. The
# server decodes it back to a latin-1 str, which is what reaches verification.
NON_ASCII_SIGNATURE_HEADER = b"sha256=\xff\xfe"
NON_ASCII_SLACK_SIGNATURE_HEADER = b"v0=\xff\xfe"

# Well-formed (hex, right length) but not the expected digest.
WRONG_SLACK_SIGNATURE = "v0=" + "0" * 64

ALERTMANAGER_PAYLOAD = {
    "alerts": [
        {
            "status": "firing",
            "labels": {"alertname": "PodCrashLooping", "namespace": "default"},
            "annotations": {"summary": "Pod is crash looping"},
        }
    ]
}

MANUAL_PAYLOAD = {
    "type": "k8s",
    "namespace": "default",
    "pod": "test-pod",
    "description": "Test incident",
}

GITHUB_PAYLOAD = {
    "action": "completed",
    "workflow_run": {
        "conclusion": "failure",
        "id": 12345,
        "name": "CI",
        "head_branch": "main",
        "head_sha": "abc123def456",
        "html_url": "https://github.com/org/repo/actions/runs/12345",
    },
    "repository": {"full_name": "org/repo"},
}


def _sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def assert_not_configured(response, env_var: str = "WEBHOOK_SECRET") -> None:
    """No secret and no opt-out: 503 naming the variable to set (#64)."""
    assert response.status_code == 503
    assert env_var in response.json()["detail"]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("WEBHOOK_SECRET", SECRET)
    return TestClient(app)


@pytest.fixture
def no_secret_client(monkeypatch):
    monkeypatch.delenv("WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("WEBHOOK_AUTH_DISABLED", raising=False)
    return TestClient(app)


@pytest.fixture
def error_reporting_client(monkeypatch):
    """Client that surfaces an unhandled server error as a 500 response.

    With the default ``raise_server_exceptions=True`` the exception propagates out
    of the client instead, so a crash could not be distinguished from a rejection.
    """
    monkeypatch.setenv("WEBHOOK_SECRET", SECRET)
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def slack_client(monkeypatch):
    monkeypatch.setenv("SLACK_SIGNING_SECRET", SLACK_SECRET)
    return TestClient(app, raise_server_exceptions=False)


class TestAlertmanagerWebhookAuth:
    def test_valid_signature_accepted(self, client):
        body = json.dumps(ALERTMANAGER_PAYLOAD).encode()
        response = client.post(
            "/webhook/alertmanager",
            headers={"X-Hub-Signature-256": _sign(body)},
            content=body,
        )
        assert response.status_code == 200
        assert response.json()["status"] == "queued"

    def test_invalid_signature_rejected(self, client):
        body = json.dumps(ALERTMANAGER_PAYLOAD).encode()
        response = client.post(
            "/webhook/alertmanager",
            headers={"X-Hub-Signature-256": "sha256=invalid"},
            content=body,
        )
        assert response.status_code == 401

    def test_missing_signature_rejected(self, client):
        body = json.dumps(ALERTMANAGER_PAYLOAD).encode()
        response = client.post("/webhook/alertmanager", content=body)
        assert response.status_code == 401

    def test_signature_for_different_body_rejected(self, client):
        real_body = json.dumps(ALERTMANAGER_PAYLOAD).encode()
        other_body = json.dumps({"alerts": []}).encode()
        response = client.post(
            "/webhook/alertmanager",
            headers={"X-Hub-Signature-256": _sign(other_body)},
            content=real_body,
        )
        assert response.status_code == 401

    def test_no_secret_fails_closed(self, no_secret_client):
        body = json.dumps(ALERTMANAGER_PAYLOAD).encode()
        response = no_secret_client.post("/webhook/alertmanager", content=body)
        assert_not_configured(response)


class TestManualWebhookAuth:
    def test_valid_signature_accepted(self, client):
        body = json.dumps(MANUAL_PAYLOAD).encode()
        response = client.post(
            "/webhook/manual",
            headers={"X-Hub-Signature-256": _sign(body)},
            content=body,
        )
        assert response.status_code == 200
        assert response.json()["status"] == "queued"

    def test_invalid_signature_rejected(self, client):
        body = json.dumps(MANUAL_PAYLOAD).encode()
        response = client.post(
            "/webhook/manual",
            headers={"X-Hub-Signature-256": "sha256=invalid"},
            content=body,
        )
        assert response.status_code == 401

    def test_missing_signature_rejected(self, client):
        body = json.dumps(MANUAL_PAYLOAD).encode()
        response = client.post("/webhook/manual", content=body)
        assert response.status_code == 401

    def test_signature_for_different_body_rejected(self, client):
        real_body = json.dumps(MANUAL_PAYLOAD).encode()
        other_body = json.dumps({"type": "k8s"}).encode()
        response = client.post(
            "/webhook/manual",
            headers={"X-Hub-Signature-256": _sign(other_body)},
            content=real_body,
        )
        assert response.status_code == 401

    def test_no_secret_fails_closed(self, no_secret_client):
        body = json.dumps(MANUAL_PAYLOAD).encode()
        response = no_secret_client.post("/webhook/manual", content=body)
        assert_not_configured(response)


class TestGitHubWebhookRegression:
    """Ensure the existing GitHub webhook auth path still works."""

    def test_valid_signature_accepted(self, client):
        body = json.dumps(GITHUB_PAYLOAD).encode()
        response = client.post(
            "/webhook/github",
            headers={
                "X-GitHub-Event": "workflow_run",
                "X-Hub-Signature-256": _sign(body),
            },
            content=body,
        )
        assert response.status_code == 200
        assert response.json()["status"] == "queued"

    def test_invalid_signature_rejected(self, client):
        body = json.dumps(GITHUB_PAYLOAD).encode()
        response = client.post(
            "/webhook/github",
            headers={
                "X-GitHub-Event": "workflow_run",
                "X-Hub-Signature-256": "sha256=invalid",
            },
            content=body,
        )
        assert response.status_code == 401

    def test_no_secret_fails_closed(self, no_secret_client):
        body = json.dumps(GITHUB_PAYLOAD).encode()
        response = no_secret_client.post(
            "/webhook/github",
            headers={"X-GitHub-Event": "workflow_run"},
            content=body,
        )
        assert_not_configured(response)


class TestMalformedSignatureRejected:
    """A malformed request must be rejected with 401, never crash with a 500.

    Signature verification is unauthenticated, so anything that makes it raise is
    reachable by any caller. Fail closed: reject, do not error out.
    """

    def test_non_ascii_signature_header_rejected(self, error_reporting_client):
        body = json.dumps(MANUAL_PAYLOAD).encode()
        response = error_reporting_client.post(
            "/webhook/manual",
            headers={"X-Hub-Signature-256": NON_ASCII_SIGNATURE_HEADER},
            content=body,
        )
        assert response.status_code == 401

    def test_non_ascii_slack_signature_header_rejected(self, slack_client):
        response = slack_client.post(
            "/slack/action",
            headers={
                "X-Slack-Signature": NON_ASCII_SLACK_SIGNATURE_HEADER,
                "X-Slack-Request-Timestamp": str(int(time.time())),
            },
            content=b"payload=%7B%7D",
        )
        assert response.status_code == 401

    def test_non_utf8_slack_body_rejected(self, slack_client):
        response = slack_client.post(
            "/slack/action",
            headers={
                "X-Slack-Signature": WRONG_SLACK_SIGNATURE,
                "X-Slack-Request-Timestamp": str(int(time.time())),
            },
            content=b"\xff\xfe",
        )
        assert response.status_code == 401


class TestFailClosedOptOut:
    """WEBHOOK_AUTH_DISABLED / SLACK_AUTH_DISABLED only apply while no secret is set (#64)."""

    @pytest.fixture
    def env(self, monkeypatch):
        for name in (
            "WEBHOOK_SECRET",
            "WEBHOOK_AUTH_DISABLED",
            "SLACK_SIGNING_SECRET",
            "SLACK_AUTH_DISABLED",
            "PAGERDUTY_WEBHOOK_SECRET",
        ):
            monkeypatch.delenv(name, raising=False)
        return monkeypatch

    @pytest.mark.parametrize("value", ["true", "1", "yes", "TRUE"])
    def test_opt_out_accepts_unsigned_webhook(self, env, value):
        env.setenv("WEBHOOK_AUTH_DISABLED", value)
        response = TestClient(app).post("/webhook/manual", json=MANUAL_PAYLOAD)
        assert response.status_code == 200
        assert response.json()["status"] == "queued"

    @pytest.mark.parametrize("value", ["false", "0", "", "no"])
    def test_other_opt_out_values_fail_closed(self, env, value):
        env.setenv("WEBHOOK_AUTH_DISABLED", value)
        assert_not_configured(TestClient(app).post("/webhook/manual", json=MANUAL_PAYLOAD))

    def test_configured_secret_is_verified_even_with_opt_out(self, env):
        env.setenv("WEBHOOK_SECRET", SECRET)
        env.setenv("WEBHOOK_AUTH_DISABLED", "true")
        client = TestClient(app)
        body = json.dumps(MANUAL_PAYLOAD).encode()
        assert client.post("/webhook/manual", content=body).status_code == 401
        signed = client.post("/webhook/manual", content=body, headers={"X-Hub-Signature-256": _sign(body)})
        assert signed.status_code == 200

    def test_bearer_routes_fail_closed_without_secret(self, env):
        response = TestClient(app).post(
            "/webhook/grafana",
            json=ALERTMANAGER_PAYLOAD,
            headers={"Authorization": "Bearer anything"},
        )
        assert_not_configured(response)

    def test_pagerduty_fails_closed_without_any_secret(self, env):
        response = TestClient(app).post("/webhook/pagerduty", json={"event": {}})
        assert_not_configured(response)

    def test_health_still_works_without_secrets(self, env):
        assert TestClient(app).get("/health").status_code == 200

    def test_slack_fails_closed_without_signing_secret(self, env):
        response = TestClient(app).post("/slack/action", content=b"payload=%7B%7D")
        assert_not_configured(response, "SLACK_SIGNING_SECRET")

    def test_slack_opt_out_accepts_unsigned_request(self, env):
        env.setenv("SLACK_AUTH_DISABLED", "true")
        response = TestClient(app).post("/slack/action", content=b"payload=%7B%7D")
        # Past authentication: the empty payload reaches the handler's action dispatch.
        assert response.status_code == 200
        assert response.json() == {"text": "Unknown action"}

    def test_configured_slack_secret_is_verified_even_with_opt_out(self, env):
        env.setenv("SLACK_SIGNING_SECRET", SLACK_SECRET)
        env.setenv("SLACK_AUTH_DISABLED", "true")
        response = TestClient(app).post(
            "/slack/action",
            headers={
                "X-Slack-Signature": WRONG_SLACK_SIGNATURE,
                "X-Slack-Request-Timestamp": str(int(time.time())),
            },
            content=b"payload=%7B%7D",
        )
        assert response.status_code == 401

    def test_webhook_opt_out_does_not_disable_slack(self, env):
        env.setenv("WEBHOOK_AUTH_DISABLED", "true")
        response = TestClient(app).post("/slack/action", content=b"payload=%7B%7D")
        assert_not_configured(response, "SLACK_SIGNING_SECRET")
