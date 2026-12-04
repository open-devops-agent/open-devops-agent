"""
Replay protection for signed webhooks (#194).

A signature covers the body, so a captured request stays valid forever. These
tests pin the two ways out: a delivery id is remembered for a day, and a request
signed over ``"{timestamp}.{body}"`` stops being accepted once the timestamp is
older than the window.
"""

import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timedelta, timezone

# DevOpsAgent is instantiated at import time and requires a key.
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy-test-key")

import pytest
from fastapi.testclient import TestClient

from api import webhook_auth as wa
from api.server import app
from services import webhook_replay as wr
from storage.memory_storage import MemoryStorage

SECRET = "replay-test-secret"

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

MANUAL_PAYLOAD = {
    "type": "k8s",
    "namespace": "default",
    "pod": "test-pod",
    "description": "Test incident",
}

GITLAB_PAYLOAD = {
    "object_kind": "merge_request",
    "object_attributes": {"action": "open", "iid": 7, "title": "Retry the fixture"},
    "project": {"path_with_namespace": "org/repo"},
}

BITBUCKET_PAYLOAD = {
    "pullrequest": {"id": 7, "title": "Retry the fixture", "state": "OPEN", "draft": False},
    "repository": {"full_name": "org/repo"},
}


def _sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _sign_at(timestamp: int, body: bytes, secret: str = SECRET) -> str:
    material = f"{timestamp}.".encode() + body
    return "sha256=" + hmac.new(secret.encode(), material, hashlib.sha256).hexdigest()


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("WEBHOOK_REQUIRE_TIMESTAMP", raising=False)
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def ledger():
    return wr.DeliveryLedger(MemoryStorage())


class TestTimestampedSignature:
    """The signature covers ``"{timestamp}.{body}"``, like Stripe and Slack."""

    def test_a_timestamped_signature_is_accepted(self):
        body = b'{"a": 1}'
        timestamp = int(time.time())
        assert wa.verify_timestamped_signature(body, str(timestamp), _sign_at(timestamp, body), SECRET)

    def test_a_body_changed_after_signing_is_rejected(self):
        timestamp = int(time.time())
        signed = _sign_at(timestamp, b'{"a": 1}')
        assert not wa.verify_timestamped_signature(b'{"a": 2}', str(timestamp), signed, SECRET)

    def test_a_timestamp_moved_after_signing_is_rejected(self):
        # The timestamp is inside the signed string, so rewriting the header
        # invalidates the signature instead of refreshing an old request.
        body = b'{"a": 1}'
        timestamp = int(time.time())
        signed = _sign_at(timestamp, body)
        assert not wa.verify_timestamped_signature(body, str(timestamp + 1), signed, SECRET)

    def test_a_stale_timestamp_is_rejected(self):
        body = b'{"a": 1}'
        timestamp = int(time.time()) - (wa.DEFAULT_TIMESTAMP_AGE_SEC + 1)
        assert not wa.verify_timestamped_signature(body, str(timestamp), _sign_at(timestamp, body), SECRET)

    def test_a_timestamp_just_inside_the_window_is_accepted(self):
        body = b'{"a": 1}'
        timestamp = int(time.time()) - (wa.DEFAULT_TIMESTAMP_AGE_SEC - 1)
        assert wa.verify_timestamped_signature(body, str(timestamp), _sign_at(timestamp, body), SECRET)

    def test_a_timestamp_from_the_future_is_rejected(self):
        # Clock skew is allowed for, but not an unbounded forward jump: a far
        # future timestamp would otherwise pin the request as fresh for hours.
        body = b'{"a": 1}'
        timestamp = int(time.time()) + (wa.DEFAULT_TIMESTAMP_AGE_SEC + 60)
        assert not wa.verify_timestamped_signature(body, str(timestamp), _sign_at(timestamp, body), SECRET)

    def test_a_non_numeric_timestamp_is_rejected(self):
        body = b'{"a": 1}'
        assert not wa.verify_timestamped_signature(body, "not-a-number", _sign_at(0, body), SECRET)

    def test_a_missing_timestamp_is_rejected(self):
        body = b'{"a": 1}'
        assert not wa.verify_timestamped_signature(body, None, _sign(body), SECRET)

    def test_a_body_that_is_not_utf8_still_verifies(self):
        # The body stays bytes, so a payload that will not decode still has a
        # signature we can compute — and the auth path must not report it as a
        # mismatch only because decoding failed.
        body = b"\xff\xfe\x00payload"
        timestamp = int(time.time())
        assert wa.verify_timestamped_signature(body, str(timestamp), _sign_at(timestamp, body), SECRET)


class TestTimestampAgeSetting:
    """`WEBHOOK_TIMESTAMP_AGE_SEC` is documented, so it has to be read.

    Before this the setting appeared in `.env.example` but only the constant was
    ever used, so an operator who narrowed the window got no narrower window.
    """

    def test_the_window_follows_the_setting(self, monkeypatch):
        monkeypatch.setenv("WEBHOOK_TIMESTAMP_AGE_SEC", "60")
        body = b'{"a": 1}'
        inside = int(time.time()) - 30
        outside = int(time.time()) - 90
        assert wa.verify_timestamped_signature(body, str(inside), _sign_at(inside, body), SECRET)
        assert not wa.verify_timestamped_signature(body, str(outside), _sign_at(outside, body), SECRET)

    def test_an_unreadable_setting_falls_back_to_the_default(self, monkeypatch):
        monkeypatch.setenv("WEBHOOK_TIMESTAMP_AGE_SEC", "not-a-number")
        assert wa.timestamp_age_sec() == wa.DEFAULT_TIMESTAMP_AGE_SEC

    def test_a_negative_setting_refuses_requests_rather_than_accepting_them(self, monkeypatch):
        # A negative window would otherwise invert the comparison and accept
        # everything, which is the opposite of what the setting is for.
        monkeypatch.setenv("WEBHOOK_TIMESTAMP_AGE_SEC", "-1")
        assert wa.timestamp_age_sec() == 0
        body = b'{"a": 1}'
        timestamp = int(time.time()) - 5
        assert not wa.verify_timestamped_signature(body, str(timestamp), _sign_at(timestamp, body), SECRET)


class TestSignatureSchemeSwitch:
    """`WEBHOOK_REQUIRE_TIMESTAMP` decides whether the old scheme still works."""

    def test_the_old_scheme_works_while_the_timestamp_is_optional(self, monkeypatch):
        monkeypatch.delenv("WEBHOOK_REQUIRE_TIMESTAMP", raising=False)
        body = b'{"a": 1}'
        assert wa.verify_signed_payload(body, _sign(body), SECRET)

    def test_the_old_scheme_is_refused_when_a_timestamp_is_required(self, monkeypatch):
        # This is the point of the switch: a signature over the body alone never
        # expires, so with the timestamp required it must not authenticate.
        monkeypatch.setenv("WEBHOOK_REQUIRE_TIMESTAMP", "true")
        body = b'{"a": 1}'
        assert not wa.verify_signed_payload(body, _sign(body), SECRET)

    def test_a_timestamped_request_works_when_a_timestamp_is_required(self, monkeypatch):
        monkeypatch.setenv("WEBHOOK_REQUIRE_TIMESTAMP", "true")
        body = b'{"a": 1}'
        timestamp = int(time.time())
        assert wa.verify_signed_payload(body, _sign_at(timestamp, body), SECRET, str(timestamp))

    @pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on"])
    def test_the_switch_accepts_the_usual_spellings(self, monkeypatch, value):
        monkeypatch.setenv("WEBHOOK_REQUIRE_TIMESTAMP", value)
        assert wa.timestamp_required()

    @pytest.mark.parametrize("value", ["", "0", "false", "no", "off"])
    def test_the_switch_is_off_for_the_rest(self, monkeypatch, value):
        monkeypatch.setenv("WEBHOOK_REQUIRE_TIMESTAMP", value)
        assert not wa.timestamp_required()

    def test_a_timestamped_signature_is_not_a_body_signature(self):
        # Guards the downgrade path: if a timestamped digest were also accepted
        # as a plain body digest, an old request could be replayed with the
        # timestamp stripped from the header.
        body = b'{"a": 1}'
        timestamp = int(time.time())
        assert not wa.verify_hmac_sha256_signature(body, _sign_at(timestamp, body), SECRET)


class TestDeliveryLedger:
    def test_the_first_delivery_is_fresh(self, ledger):
        fresh, marker = ledger.claim("acme", "github", "d-1")
        assert fresh
        assert marker["delivery_id"] == "d-1"

    def test_the_second_delivery_is_a_duplicate(self, ledger):
        ledger.claim("acme", "github", "d-1")
        fresh, marker = ledger.claim("acme", "github", "d-1")
        assert not fresh
        assert marker["delivery_id"] == "d-1"

    def test_a_different_source_is_a_different_delivery(self, ledger):
        ledger.claim("acme", "github", "d-1")
        assert ledger.claim("acme", "gitlab", "d-1")[0]

    def test_a_different_org_is_a_different_delivery(self, ledger):
        ledger.claim("acme", "github", "d-1")
        assert ledger.claim("other", "github", "d-1")[0]

    def test_no_delivery_id_is_never_a_duplicate(self, ledger):
        assert ledger.claim("acme", "github", "")[0]
        assert ledger.claim("acme", "github", "")[0]

    def test_the_window_can_be_switched_off(self, ledger, monkeypatch):
        monkeypatch.setenv("WEBHOOK_DELIVERY_TTL_SEC", "0")
        ledger.claim("acme", "github", "d-1")
        assert ledger.claim("acme", "github", "d-1")[0]

    def test_a_marker_past_the_window_is_fresh_again(self, ledger):
        # A sender may reuse an id, so an expired marker must not silence it.
        ledger.claim("acme", "github", "d-1")
        key = ledger.storage.org_prefix(
            "acme", wr.CATEGORY, f"github-{wr.delivery_digest('github', 'd-1')}.json"
        )
        ledger.storage.put_json(
            key,
            {
                "source": "github",
                "delivery_id": "d-1",
                "received_at": (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat(),
            },
        )
        assert ledger.claim("acme", "github", "d-1")[0]

    def test_an_unreadable_marker_is_fresh_again(self, ledger):
        ledger.claim("acme", "github", "d-1")
        key = ledger.storage.org_prefix(
            "acme", wr.CATEGORY, f"github-{wr.delivery_digest('github', 'd-1')}.json"
        )
        ledger.storage.put_json(key, {"source": "github", "delivery_id": "d-1", "received_at": "yesterday"})
        assert ledger.claim("acme", "github", "d-1")[0]

    def test_a_shorter_window_can_be_asked_for(self, ledger):
        # Signatures are only useful inside the timestamp window, so they are
        # remembered for that, not for the delivery TTL.
        ledger.claim("acme", "manual-signature", "sig-1", ttl=0)
        assert ledger.claim("acme", "manual-signature", "sig-1", ttl=0)[0]
        ledger.claim("acme", "manual-signature", "sig-2", ttl=60)
        assert not ledger.claim("acme", "manual-signature", "sig-2", ttl=60)[0]


class TestGithubDeliveryReplay:
    def test_a_replayed_delivery_is_reported_as_a_duplicate(self, client):
        body = json.dumps(GITHUB_PAYLOAD).encode()
        headers = {
            "X-GitHub-Event": "workflow_run",
            "X-Hub-Signature-256": _sign(body),
            "X-GitHub-Delivery": "72d3162e-cc78-11e3-81ab-4c9367dc0958",
        }
        first = client.post("/webhook/github", headers=headers, content=body)
        second = client.post("/webhook/github", headers=headers, content=body)

        assert first.status_code == 200
        assert first.json()["status"] == "queued"
        assert second.status_code == 200
        assert second.json()["status"] == "duplicate"

    def test_a_new_delivery_is_queued(self, client):
        body = json.dumps(GITHUB_PAYLOAD).encode()
        base = {"X-GitHub-Event": "workflow_run", "X-Hub-Signature-256": _sign(body)}
        first = client.post("/webhook/github", headers={**base, "X-GitHub-Delivery": "d-1"}, content=body)
        second = client.post("/webhook/github", headers={**base, "X-GitHub-Delivery": "d-2"}, content=body)

        assert first.json()["status"] == "queued"
        assert second.json()["status"] == "queued"

    def test_the_same_delivery_id_under_two_orgs_is_not_a_repeat(self, client):
        # The ledger is keyed per organisation, so two tenants that happen to
        # collide on an id must not suppress each other's delivery.
        body = json.dumps(GITHUB_PAYLOAD).encode()
        base = {
            "X-GitHub-Event": "workflow_run",
            "X-Hub-Signature-256": _sign(body),
            "X-GitHub-Delivery": "shared-id",
        }
        first = client.post("/webhook/github", headers={**base, "X-Org-ID": "org-a"}, content=body)
        second = client.post("/webhook/github", headers={**base, "X-Org-ID": "org-b"}, content=body)

        assert first.json()["status"] == "queued"
        assert second.json()["status"] == "queued"

    def test_a_sender_without_a_delivery_id_is_handled_every_time(self, client):
        # Not every deployment sends the header; dropping those would be worse
        # than the replay it allows.
        body = json.dumps(GITHUB_PAYLOAD).encode()
        headers = {"X-GitHub-Event": "workflow_run", "X-Hub-Signature-256": _sign(body)}
        assert client.post("/webhook/github", headers=headers, content=body).json()["status"] == "queued"
        assert client.post("/webhook/github", headers=headers, content=body).json()["status"] == "queued"

    def test_an_invalid_signature_is_still_rejected_on_a_repeat(self, client):
        # The duplicate check runs after auth, so a forged replay gets 401 and
        # never reaches the ledger — it cannot mark an id as seen either.
        body = json.dumps(GITHUB_PAYLOAD).encode()
        good = {
            "X-GitHub-Event": "workflow_run",
            "X-Hub-Signature-256": _sign(body),
            "X-GitHub-Delivery": "d-3",
        }
        client.post("/webhook/github", headers=good, content=body)
        forged = {**good, "X-Hub-Signature-256": "sha256=invalid"}
        assert client.post("/webhook/github", headers=forged, content=body).status_code == 401


class TestOtherSenderDeliveryReplay:
    def test_a_replayed_gitlab_delivery_is_a_duplicate(self, client):
        body = json.dumps(GITLAB_PAYLOAD).encode()
        headers = {
            "X-Gitlab-Event": "Merge Request Hook",
            "X-Hub-Signature-256": _sign(body),
            "X-Gitlab-Event-UUID": "gitlab-uuid-1",
        }
        client.post("/webhook/gitlab", headers=headers, content=body)
        second = client.post("/webhook/gitlab", headers=headers, content=body)
        assert second.json()["status"] == "duplicate"

    def test_a_replayed_bitbucket_delivery_is_a_duplicate(self, client):
        body = json.dumps(BITBUCKET_PAYLOAD).encode()
        headers = {
            "X-Event-Key": "pullrequest:created",
            "X-Hub-Signature-256": _sign(body),
            "X-Request-UUID": "bitbucket-uuid-1",
        }
        client.post("/webhook/bitbucket", headers=headers, content=body)
        second = client.post("/webhook/bitbucket", headers=headers, content=body)
        assert second.json()["status"] == "duplicate"


class TestManualTimestamp:
    def test_a_request_with_a_stale_timestamp_is_rejected(self, client):
        body = json.dumps(MANUAL_PAYLOAD).encode()
        timestamp = int(time.time()) - (wa.DEFAULT_TIMESTAMP_AGE_SEC + 1)
        response = client.post(
            "/webhook/manual",
            headers={
                "X-Hub-Signature-256": _sign_at(timestamp, body),
                "X-Webhook-Timestamp": str(timestamp),
            },
            content=body,
        )
        assert response.status_code == 401

    def test_a_request_without_a_timestamp_is_refused_when_one_is_required(self, client, monkeypatch):
        monkeypatch.setenv("WEBHOOK_REQUIRE_TIMESTAMP", "true")
        body = json.dumps(MANUAL_PAYLOAD).encode()
        response = client.post(
            "/webhook/manual",
            headers={"X-Hub-Signature-256": _sign(body)},
            content=body,
        )
        assert response.status_code == 401

    def test_the_same_timestamped_request_is_only_handled_once(self, client):
        # This sender has no delivery id, so the signature itself is what gets
        # remembered for the window.
        body = json.dumps(MANUAL_PAYLOAD).encode()
        timestamp = int(time.time())
        headers = {
            "X-Hub-Signature-256": _sign_at(timestamp, body),
            "X-Webhook-Timestamp": str(timestamp),
        }
        first = client.post("/webhook/manual", headers=headers, content=body)
        second = client.post("/webhook/manual", headers=headers, content=body)

        assert first.json()["status"] == "queued"
        assert second.json()["status"] == "duplicate"

    def test_a_fresh_timestamp_is_handled(self, client):
        body = json.dumps(MANUAL_PAYLOAD).encode()
        first_ts = int(time.time())
        second_ts = first_ts + 1
        first = client.post(
            "/webhook/manual",
            headers={
                "X-Hub-Signature-256": _sign_at(first_ts, body),
                "X-Webhook-Timestamp": str(first_ts),
            },
            content=body,
        )
        second = client.post(
            "/webhook/manual",
            headers={
                "X-Hub-Signature-256": _sign_at(second_ts, body),
                "X-Webhook-Timestamp": str(second_ts),
            },
            content=body,
        )

        assert first.json()["status"] == "queued"
        assert second.json()["status"] == "queued"


class TestFailedDeliveryCanBeRetried:
    """A handler that raised must not eat the sender's retry (#194).

    Senders reuse the delivery id when they redeliver, so a marker left behind
    by a failed attempt would answer every retry with ``duplicate`` until it
    expired and the event would never be seen.
    """

    def test_the_marker_records_the_key_it_was_stored_under(self, ledger):
        fresh, marker = ledger.claim("org-a", "github", "delivery-1")
        assert fresh is True
        assert marker["key"]

    def test_releasing_hands_the_id_back(self, ledger):
        fresh, marker = ledger.claim("org-a", "github", "delivery-1")
        assert fresh is True
        assert ledger.release(marker) is True
        again, _ = ledger.claim("org-a", "github", "delivery-1")
        assert again is True

    def test_a_delivery_with_no_id_has_nothing_to_release(self, ledger):
        fresh, marker = ledger.claim("org-a", "manual", "")
        assert fresh is True
        assert ledger.release(marker) is False

    def test_a_retry_after_a_failure_is_queued(self, client, monkeypatch):
        import api.server as srv

        state = {"fail": True}

        async def enqueue(*args, **kwargs):
            if state["fail"]:
                raise RuntimeError("storage is down")
            return "INC-retry"

        monkeypatch.setattr(srv, "_enqueue_webhook_incident", enqueue)
        body = json.dumps(GITHUB_PAYLOAD).encode()
        headers = {
            "X-GitHub-Event": "workflow_run",
            "X-Hub-Signature-256": _sign(body),
            "X-GitHub-Delivery": "retry-after-failure-1",
        }

        assert client.post("/webhook/github", headers=headers, content=body).status_code == 500

        state["fail"] = False
        retry = client.post("/webhook/github", headers=headers, content=body)
        assert retry.status_code == 200
        assert retry.json()["status"] == "queued"
