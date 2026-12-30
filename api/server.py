"""
DevOps AI Agent — FastAPI Webhook Server
Receives events from GitHub, Alertmanager, and manual triggers.
Durable queue + cloud storage for audit, logs, checkpoints, and org docs.
"""
import asyncio
import base64
import binascii
import functools
import hashlib
import hmac
import html
import inspect
import json
import os
import re
import time
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from uuid import uuid4
from typing import Annotated, Any, Callable, Dict, List, Optional, Tuple, Union

import httpx
import structlog
from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, StringConstraints

from agent.core import DevOpsAgent
from agent.classifier import classify_issue
from api.api_auth import api_auth_disabled, require_org_access, require_platform_admin
from api.ip_allowlist import allowlist_enabled, client_ip_from_headers, ip_allowed
from api.rate_limit import check_rate_limit
from api.webhook_auth import (
    _signatures_equal,
    bearer_token,
    get_slack_signing_secret,
    get_webhook_secret,
    hide_query_tokens_in_access_log,
    slack_auth_disabled,
    verify_hmac_sha256_signature,
    timestamp_age_sec,
    verify_signed_payload,
    verify_slack_signature,
    verify_static_webhook_token,
    verify_webhook_auth,
    verify_webhook_request,
    webhook_auth_disabled,
)
from services.background_lock import (
    acquire_background_worker_lock,
    release_background_worker_lock,
)
from services.alert_dedupe import AlertDeduper
from services.cloud_alerts import (
    CloudAlert,
    PayloadError,
    azure_monitor_alert,
    cloudwatch_alert,
    datadog_alert,
)
from services.webhook_replay import DeliveryLedger
from services.incident_queue import QUEUE_PENDING, QUEUE_PROCESSING, IncidentQueue
from services import metrics, sns
from services.approval_store import (
    LATE_APPROVAL_SECONDS,
    ApprovalExpiryNotices,
    CommandApprovalStore,
    format_duration,
    format_utc,
    message_too_old,
    reference_expiry,
)
from services.incident_store import IncidentStore
from storage.memory_storage import MemoryStorage
from tools.documentation_generator import render_incident_docs
from services.org_docs import OrgDocs
from services.emergency_stop import EmergencyStop
from services.escalation import EscalationDecision, EscalationService, parse_queue_timestamp
from services.org_config import CredentialValidationError, OrgConfig, org_auto_apply
from services.org_context import org_agent_credentials, org_credentials
from services.pii_scrubber import scrub_dict, scrub_text
from tools.containment import (
    ContainmentStatus,
    containment_records,
    expire_open_records,
    prune_prechecks,
    record_containment_outcome,
    remind_expired_blocks,
)
from tools.notify import SlackNotifier, neutralise_backticks
from tools.safety import active_emergency_stops

load_dotenv()

log = structlog.get_logger()
hide_query_tokens_in_access_log()

agent = DevOpsAgent()
notifier = SlackNotifier()
incident_queue = IncidentQueue()
alert_deduper = AlertDeduper()
delivery_ledger = DeliveryLedger()
incident_store = IncidentStore()
org_docs = OrgDocs()
org_config = OrgConfig()
escalation_service = EscalationService()

_queue_worker_task: Optional[asyncio.Task] = None
_retention_task: Optional[asyncio.Task] = None
_containment_task: Optional[asyncio.Task] = None
_background_lock_handle = None
_queue_running = False

RETENTION_INTERVAL_SEC = 24 * 60 * 60  # one retention pass per day


def _org_id(context: dict, header_org: Optional[str] = None) -> str:
    return context.get("org_id") or header_org or os.getenv("ORG_ID", "default")


async def process_incident(entry: dict):
    """Process a single queued incident with checkpoint resume support."""
    incident_id = entry["incident_id"]
    org_id = entry["org_id"]
    context = entry.get("context", {})
    context["org_id"] = org_id
    context["incident_id"] = incident_id
    started_at = parse_queue_timestamp(entry)

    log.info("Processing incident", id=incident_id, org_id=org_id)

    async with org_agent_credentials(org_id, agent, escalation_service):
        await _process_incident_with_org_creds(entry, incident_id, org_id, context, started_at)


def _save_incident_docs(org_id: str, incident_id: str, context: dict, result: dict) -> None:
    """Write postmortem/runbook/KB markdown next to the incident's logs (AUTO_DOCUMENTATION)."""
    if os.getenv("AUTO_DOCUMENTATION", "true").lower() != "true":
        return
    if (result.get("issue_type") or context.get("type")) == "code_review":
        return
    try:
        for filename, markdown in render_incident_docs(incident_id, context, result).items():
            incident_store.save_document(org_id, incident_id, filename, markdown)
    except Exception as exc:  # documentation must never fail the incident
        log.warning("incident_docs_failed", id=incident_id, error=str(exc))


def _org_auto_apply(org_id: str) -> Optional[dict]:
    """The org's effective AUTO_APPLY for /status and incident records, or None if its config can't be read."""
    try:
        return org_auto_apply(org_id, org_config)
    except Exception as exc:  # reporting must never fail the incident or the status call
        log.warning("auto_apply_effective_failed", org_id=org_id, error=str(exc))
        return None


async def _process_incident_with_org_creds(
    entry: dict, incident_id: str, org_id: str, context: dict, started_at
):
    result = None
    auto_apply = _org_auto_apply(org_id)
    processing_started = time.monotonic()

    try:
        result = await agent.run(context, incident_id=incident_id, resume=True)
        metrics.record_incident(
            context,
            "resolved" if result.get("resolved") else "unresolved",
            time.monotonic() - processing_started,
        )

        decision = escalation_service.evaluate(
            incident_id, org_id, context, result, started_at
        )
        escalation_outcome = None
        if decision.should_escalate:
            escalation_outcome = await escalation_service.escalate(decision, incident_id, org_id)

        audit_entry = scrub_dict({
            "id": incident_id,
            "org_id": org_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "incident": context,
            "diagnosis": result.get("diagnosis"),
            "actions_taken": result.get("actions", []),
            "resolved": result.get("resolved", False),
            "fix_applied": result.get("fix_applied", False),
            "suggestions_only": result.get("suggestions_only", False),
            "suggested_fixes": result.get("suggested_fixes", []),
            "verification": result.get("verification"),
            "ai_reasoning": result.get("reasoning"),
            "grounding": result.get("grounding"),
            "steps": result.get("steps"),
            "duration_minutes": decision.duration_minutes,
            "escalated": decision.should_escalate,
            "escalation_reasons": decision.reasons,
            "escalation": escalation_outcome,
            "auto_apply_effective": auto_apply,
        })
        incident_store.save_audit(org_id, incident_id, audit_entry)
        incident_queue.mark_completed(org_id, incident_id, result)
        _save_incident_docs(org_id, incident_id, context, result)

        await notifier.send_resolution(incident_id, result)
        log.info(
            "Incident handled",
            id=incident_id,
            resolved=result.get("resolved"),
            escalated=decision.should_escalate,
        )

    except Exception as e:
        log.error("Incident handling failed", id=incident_id, error=str(e))
        # A failed run still carries what the agent established before failing
        # (security re-type, threat findings, prompt injection).
        partial = getattr(e, "partial_result", None) if result is None else None
        if result is None:
            metrics.record_incident(
                {**context, "type": (partial or {}).get("issue_type") or context.get("type")},
                "failed",
                time.monotonic() - processing_started,
            )
        decision = escalation_service.evaluate(
            incident_id, org_id, context, result or partial, started_at, error=str(e)
        )
        escalation_outcome = None
        if decision.should_escalate:
            escalation_outcome = await escalation_service.escalate(decision, incident_id, org_id)

        incident_queue.mark_failed(org_id, incident_id, str(e))
        await notifier.send_error(incident_id, scrub_text(str(e)))

        incident_store.save_audit(org_id, incident_id, scrub_dict({
            "id": incident_id,
            "org_id": org_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "incident": context,
            "resolved": False,
            "issue_type": (partial or {}).get("issue_type") or context.get("type"),
            "threat_findings": (partial or {}).get("threat_findings"),
            "error": scrub_text(str(e)),
            "escalated": decision.should_escalate,
            "escalation_reasons": decision.reasons,
            "escalation": escalation_outcome,
            "auto_apply_effective": auto_apply,
        }))


async def _queue_worker_loop():
    """Background worker — claims and processes incidents from cloud storage queue."""
    global _queue_running
    poll_interval = float(os.getenv("QUEUE_POLL_INTERVAL_SEC", "5"))
    _queue_running = True
    log.info("Queue worker started", poll_interval=poll_interval)

    while _queue_running:
        try:
            for org_id in incident_queue.list_pending_org_ids():
                incident_queue.recover_stale_processing(org_id)
                entry = incident_queue.claim_next(org_id)
                if entry:
                    await process_incident(entry)
        except Exception as e:
            log.error("Queue worker error", error=str(e))
        await asyncio.sleep(poll_interval)


def _retention_org_ids() -> List[str]:
    """Orgs to sweep: de-duplicated union of ORG_ID and comma-separated ORG_IDS.

    Mirrors the env parsing in IncidentQueue.list_pending_org_ids.
    """
    orgs = [os.getenv("ORG_ID", "default")]
    for org in os.getenv("ORG_IDS", "").split(","):
        org = org.strip()
        if org and org not in orgs:
            orgs.append(org)
    return orgs


async def run_retention_pass():
    """Run one retention pass over every configured org.

    A storage failure in one cleanup of one org is logged and does not stop the
    pass from attempting the remaining ones; cancellation is never swallowed.
    """
    approvals = CommandApprovalStore(incident_store.storage)
    for org_id in _retention_org_ids():
        for clean_up in (incident_store.apply_retention, approvals.prune_message_decisions):
            try:
                result = clean_up(org_id)
                if inspect.isawaitable(result):
                    await result
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log.error("Retention cleanup failed", org_id=org_id, cleanup=clean_up.__name__, error=str(e))


async def _retention_loop():
    """Background retention scheduler — one pass at startup, then every 24 hours."""
    while True:
        try:
            await run_retention_pass()
        except Exception as e:
            log.error("Retention pass error", error=str(e))
        await asyncio.sleep(RETENTION_INTERVAL_SEC)


async def run_containment_reminders() -> int:
    """Remind each org's Slack about expired IP blocks (#168), with the reverse command."""
    sent = 0
    for org_id in _retention_org_ids():
        try:
            with org_credentials(org_id):
                notifier = SlackNotifier()
                sent += await remind_expired_blocks(incident_store.storage, notifier, org_id)
                sent += await ApprovalExpiryNotices().remind(notifier, org_id)
                prune_prechecks(incident_store.storage, org_id)
                expire_open_records(incident_store.storage, org_id)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.error("Containment reminder failed", org_id=org_id, error=str(e))
    return sent


async def _containment_loop():
    interval = int(os.getenv("CONTAINMENT_REMINDER_INTERVAL_SEC", "300"))
    while True:
        await asyncio.sleep(max(30, interval))
        try:
            await run_containment_reminders()
        except Exception as e:
            log.error("Containment reminder pass error", error=str(e))


async def enqueue_incident(context: dict, incident_id: Optional[str] = None) -> str:
    org = _org_id(context)
    context = dict(context)
    context["org_id"] = org
    return incident_queue.enqueue(org, context, incident_id)


def _warn_missing_webhook_secrets() -> None:
    """Warn at startup about webhook and Slack authentication settings (#64).

    Unset secrets fail closed (503), so say so; an active opt-out accepts
    unauthenticated requests, so that must not be silent either. An opt-out set
    alongside a secret has no effect, which is worth flagging as a likely mistake.
    """
    _warn_auth_setting(
        secret=get_webhook_secret(),
        disabled=webhook_auth_disabled(),
        secret_var="WEBHOOK_SECRET",
        opt_out_var="WEBHOOK_AUTH_DISABLED",
        routes="/webhook/*",
        check="signature or token verification",
    )
    _warn_auth_setting(
        secret=get_slack_signing_secret(),
        disabled=slack_auth_disabled(),
        secret_var="SLACK_SIGNING_SECRET",
        opt_out_var="SLACK_AUTH_DISABLED",
        routes="/slack/action",
        check="signature verification",
    )


def _warn_auth_setting(
    *, secret: str, disabled: bool, secret_var: str, opt_out_var: str, routes: str, check: str
) -> None:
    if secret and disabled:
        log.warning(
            f"{opt_out_var}=true is ignored because {secret_var} is set: {routes} requests are verified"
        )
    elif disabled:
        log.warning(f"{opt_out_var}=true: {routes} requests are accepted without {check}")
    elif not secret:
        log.warning(
            f"{secret_var} is not set: {routes} requests are rejected with 503 unless the "
            f"org has its own secret (set {secret_var}, or {opt_out_var}=true for local development)"
        )


def _ensure_storage_is_shared(lock_handle) -> None:
    """Refuse to run a second process on private in-memory storage (#224).

    Only the process holding the background lock runs the queue worker. With
    MemoryStorage every process has its own queue, approvals and org config, so
    a second worker would answer "queued" for incidents nobody will process and
    reject Slack approvals stored in the other process.
    """
    if lock_handle is None and isinstance(incident_store.storage, MemoryStorage):
        raise RuntimeError(
            "Another agent process is already running on in-memory storage (STORAGE_PROVIDER=memory). "
            "Each process would keep its own queue and approvals, silently losing incidents. "
            "Run a single worker (WEB_CONCURRENCY=1 / --workers 1) or configure shared storage "
            "(STORAGE_PROVIDER=s3|gcs|azure|minio)."
        )


def _ensure_storage_is_persistent(storage) -> None:
    """Warn that in-memory storage is lost on restart; refuse it in production (#196).

    The queue, audit logs, approvals and org credentials all live in storage, so a
    production server on MemoryStorage loses them on every restart or redeploy.
    ALLOW_EPHEMERAL_STORAGE=true accepts that loss explicitly.
    """
    if not isinstance(storage, MemoryStorage):
        return
    log.warning(
        "STORAGE_PROVIDER=memory: the incident queue, audit logs, approvals and org credentials "
        "are lost on restart. Set STORAGE_PROVIDER=local (with STORAGE_PATH) or a cloud provider."
    )
    production = os.getenv("ENVIRONMENT", "").strip().lower() == "production"
    allowed = os.getenv("ALLOW_EPHEMERAL_STORAGE", "false").strip().lower() in ("true", "1", "yes")
    if production and not allowed:
        raise RuntimeError(
            "Refusing to start with in-memory storage (STORAGE_PROVIDER=memory) in production "
            "(ENVIRONMENT=production): every restart would lose the incident queue, audit logs, "
            "approvals and org credentials. Set STORAGE_PROVIDER=local|s3|gcs|azure|minio, or "
            "ALLOW_EPHEMERAL_STORAGE=true to accept the loss."
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _queue_worker_task, _retention_task, _containment_task, _background_lock_handle, _queue_running
    log.info("DevOps AI Agent starting", auto_apply=os.getenv("AUTO_APPLY", "false"))
    if api_auth_disabled():
        log.warning(
            "API_AUTH_DISABLED=true: org config, docs and audit endpoints are unauthenticated"
        )
    _warn_missing_webhook_secrets()
    _background_lock_handle = acquire_background_worker_lock()
    try:
        _ensure_storage_is_persistent(incident_store.storage)
        _ensure_storage_is_shared(_background_lock_handle)
        incident_queue.adopt_legacy_reviews()
        if _background_lock_handle is None:
            log.info("Queue and retention loops are already running in another process")
        else:
            _queue_worker_task = asyncio.create_task(_queue_worker_loop())
            _retention_task = asyncio.create_task(_retention_loop())
            _containment_task = asyncio.create_task(_containment_loop())
        yield
    finally:
        _queue_running = False
        for task in (_queue_worker_task, _retention_task, _containment_task):
            if task:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        _queue_worker_task = None
        _retention_task = None
        _containment_task = None
        release_background_worker_lock(_background_lock_handle)
        _background_lock_handle = None
        log.info("DevOps AI Agent shutting down")


_PACKAGE_NAME = "devops-ai-agent"
_UNKNOWN_VERSION = "0.0.0+unknown"


def _source_version(pyproject: Path) -> Optional[str]:
    """The version in a source checkout's pyproject.toml, or None if it is not ours.

    Read with a small parser instead of tomllib so Python 3.10 needs no extra dependency.
    """
    try:
        text = pyproject.read_text(encoding="utf-8")
    except OSError:
        return None
    section = ""
    name = version_value = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("["):
            section = line
            continue
        if section != "[project]":
            continue
        match = re.match(r'^(name|version)\s*=\s*["\']([^"\']+)["\']$', line)
        if match:
            if match.group(1) == "name":
                name = match.group(2)
            else:
                version_value = match.group(2)
    return version_value if name == _PACKAGE_NAME else None


def _app_version() -> str:
    """The release this process runs (#199).

    A source checkout (and the Docker image, which runs from source) reads pyproject.toml first,
    so a stale pip-installed copy cannot report the wrong version. An installed wheel falls back
    to package metadata. Never raises: a version lookup must not stop the API from starting.
    """
    try:
        found = _source_version(Path(__file__).resolve().parents[1] / "pyproject.toml")
        if found:
            return found
        return version(_PACKAGE_NAME)
    except PackageNotFoundError:
        return _UNKNOWN_VERSION
    except Exception as exc:  # noqa: BLE001 - startup must not fail over a version string
        log.warning("Could not determine the app version", error=str(exc))
        return _UNKNOWN_VERSION


app = FastAPI(
    title="DevOps AI Agent",
    description="Autonomous incident diagnosis and remediation powered by Claude",
    version=_app_version(),
    lifespan=lifespan,
)


# ─── Helpers ──────────────────────────────────────────────────────────────────

def verify_github_signature(payload: bytes, signature: str) -> bool:
    return verify_webhook_request(payload, signature)


def _require_webhook_auth(
    body: bytes,
    signature: Optional[str] = None,
    static_token: Optional[str] = None,
    claimed_org: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> Optional[str]:
    """Authenticate a webhook. Returns the org it is bound to, or None for the platform secret.

    An org with its own WEBHOOK_SECRET (PUT /orgs/{org}/config) must sign with it:
    the platform secret is not accepted for that org (#61).
    """
    if claimed_org:
        org_secret = _org_webhook_secret(claimed_org)
        if org_secret:
            if (signature and verify_signed_payload(body, signature, org_secret, timestamp)) or (
                static_token and verify_static_webhook_token(static_token, org_secret)
            ):
                return claimed_org
            raise HTTPException(status_code=401, detail="Invalid signature")
    if get_webhook_secret():
        if not verify_webhook_auth(body, signature, static_token, timestamp):
            raise HTTPException(status_code=401, detail="Invalid signature")
        return None
    # No secret configured: fail closed unless explicitly opted out (#64).
    if webhook_auth_disabled():
        return None
    raise HTTPException(
        status_code=503,
        detail=(
            "Webhook authentication is not configured. Set WEBHOOK_SECRET "
            "(or WEBHOOK_AUTH_DISABLED=true for local development)."
        ),
    )


def _org_secret(org_id: str, key: str) -> str:
    """An org's own stored secret ("" if none). Fails closed if storage is unavailable."""
    try:
        return str(org_config.get(org_id).get(key) or "")
    except Exception as exc:
        log.error("org_secret_lookup_failed", org_id=org_id, key=key, error=str(exc))
        raise HTTPException(status_code=503, detail="Organisation configuration unavailable") from None


def _org_webhook_secret(org_id: str) -> str:
    return _org_secret(org_id, "WEBHOOK_SECRET")


def _slack_claimed_org(body: bytes) -> Optional[str]:
    """Org named in a Slack approval button (unverified; only selects the signing secret)."""
    try:
        from urllib.parse import parse_qs
        payload = json.loads(parse_qs(body.decode()).get("payload", ["{}"])[0])
        value = json.loads((payload.get("actions") or [{}])[0].get("value") or "{}")
        org = value.get("org_id") if isinstance(value, dict) else None
        return org if isinstance(org, str) and org.strip() else None
    except Exception:
        return None


def _authorize_webhook_org(bound_org: Optional[str], target_org: str) -> None:
    """Refuse to queue work for an org the request was not authenticated for (#61)."""
    if bound_org is not None:
        if target_org != bound_org:
            raise HTTPException(status_code=403, detail="Request is not authorised for this organisation")
        return
    if _org_webhook_secret(target_org):
        raise HTTPException(
            status_code=403,
            detail="This organisation has its own webhook secret: send X-Org-ID and sign with it",
        )
    if os.getenv("REQUIRE_ORG_WEBHOOK_SECRET", "false").lower() == "true" and target_org != os.getenv(
        "ORG_ID", "default"
    ):
        raise HTTPException(status_code=403, detail="Organisation has no webhook secret configured")


async def _enqueue_webhook_incident(bound_org: Optional[str], context: dict, **kwargs) -> str:
    _authorize_webhook_org(bound_org, _org_id(context))
    return await enqueue_incident(context, **kwargs)


_current_claim: ContextVar[Optional[dict]] = ContextVar("webhook_claim", default=None)


def _release_claim_on_failure(handler):
    """Hand a delivery id back to its sender when the handler raises (#194).

    The claim is taken before the body runs. Without releasing it, a storage
    error or a failing enqueue leaves the sender's automatic redelivery —
    same delivery id — answered ``duplicate`` for the whole window, and the
    event is lost.
    """

    @functools.wraps(handler)
    async def wrapper(*args, **kwargs):
        try:
            return await handler(*args, **kwargs)
        except Exception:
            marker = _current_claim.get()
            if marker:
                delivery_ledger.release(marker)
            raise

    return wrapper

def _duplicate_delivery(
    bound_org: Optional[str],
    claimed_org: Optional[str],
    source: str,
    delivery_id: Optional[str],
    ttl: Optional[int] = None,
) -> Optional[JSONResponse]:
    """A 200 for a delivery already handled inside the window (#194).

    Senders that send a delivery id are recognised by it; the ones that only
    sign the request are recognised by the signature, which is remembered for
    the timestamp window rather than the delivery TTL.
    """
    _current_claim.set(None)
    if not delivery_id:
        return None
    org = bound_org or claimed_org or os.getenv("ORG_ID", "default")
    fresh, marker = delivery_ledger.claim(org, source, delivery_id, ttl)
    _current_claim.set(marker if fresh else None)
    if fresh:
        return None
    return JSONResponse(
        {"status": "duplicate", "source": source, "delivery_id": marker.get("delivery_id", delivery_id)},
        status_code=200,
    )


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.middleware("http")
async def _security_and_metrics(request: Request, call_next):
    path = request.url.path
    # Optional IP allowlist (ALLOWED_IPS) — skip health/metrics for probes
    if allowlist_enabled() and path not in ("/health", "/metrics"):
        peer = request.client.host if request.client else None
        ip = client_ip_from_headers(
            request.headers.get("x-forwarded-for"),
            request.headers.get("x-real-ip"),
            peer,
        )
        if not ip_allowed(ip):
            return JSONResponse(status_code=403, content={"detail": "IP not allowlisted"})

    # Optional sliding-window rate limit (#64)
    peer = request.client.host if request.client else "unknown"
    retry_after = check_rate_limit(peer, path)
    if retry_after is not None:
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded"},
            headers={"Retry-After": str(retry_after)},
        )

    response = await call_next(request)
    route = request.scope.get("route")
    template = getattr(route, "path", None) or "unmatched"
    if template != "/metrics":
        metrics.HTTP_REQUESTS.labels(template, request.method, str(response.status_code)).inc()
    return response


def _refresh_metric_gauges() -> None:
    metrics.EMERGENCY_STOP.set(1 if active_emergency_stops(None) else 0)
    try:
        depth = {QUEUE_PENDING: 0, QUEUE_PROCESSING: 0}
        for org in incident_queue.list_pending_org_ids():
            for state in depth:
                prefix = incident_queue.storage.org_prefix(org, "queue", state)
                depth[state] += len(incident_queue.storage.list_keys(prefix))
        for state, count in depth.items():
            metrics.QUEUE_DEPTH.labels(state).set(count)
    except Exception as exc:  # a storage hiccup must not break scraping
        log.warning("queue_depth_metric_failed", error=str(exc))


@app.get("/metrics", include_in_schema=False)
async def prometheus_metrics(authorization: Optional[str] = Header(None)):
    """Prometheus metrics. Requires `Authorization: Bearer <METRICS_TOKEN>` when METRICS_TOKEN is set."""
    expected = os.getenv("METRICS_TOKEN", "").strip()
    if expected:
        provided = bearer_token(authorization)
        if not provided or not _signatures_equal(expected, provided):
            raise HTTPException(
                status_code=401, detail="Bearer token required", headers={"WWW-Authenticate": "Bearer"}
            )
    _refresh_metric_gauges()
    return Response(generate_latest(metrics.REGISTRY), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
async def health():
    """Liveness probe. Unauthenticated, so it reveals nothing about configuration (#225)."""
    return {"status": "ok"}


@app.get("/status")
async def status(org_id: Optional[str] = None, authorization: Optional[str] = Header(None)):
    """Runtime status for operators (viewer token, like /audit): what /health used to show."""
    org = org_id or os.getenv("ORG_ID", "default")
    require_org_access(org, authorization, min_role="viewer")
    stops = active_emergency_stops(org)
    return {
        "status": "ok",
        "version": app.version,
        "auto_apply": os.getenv("AUTO_APPLY", "false"),
        "auto_apply_effective": _org_auto_apply(org),
        "emergency_stop": bool(stops),
        "emergency_stops": stops,
        "storage_provider": os.getenv("STORAGE_PROVIDER", "memory"),
        "org_id": org,
        "queue_worker": _queue_running,
    }


@app.get("/audit")
async def get_audit(
    org_id: Optional[str] = None,
    limit: int = 50,
    authorization: Optional[str] = Header(None),
):
    """Return recent incident audit log from cloud storage (org-scoped)."""
    org = org_id or os.getenv("ORG_ID", "default")
    require_org_access(org, authorization, min_role="viewer")
    events = incident_store.list_audit(org, limit=limit)
    actions = incident_store.list_approved_actions(org, limit=limit)
    return {"org_id": org, "events": events, "total": len(events), "actions_applied": actions}


class DocUploadBody(BaseModel):
    path: str
    content: str


class OrgConfigBody(BaseModel):
    credentials: dict


def _credential_actor(authorization: Optional[str], role: str) -> str:
    """Who changed credentials, for the audit trail: role plus a token fingerprint (never the token)."""
    token = bearer_token(authorization)
    if not token:
        return f"api:{role}:unauthenticated"
    return f"api:{role}:{hashlib.sha256(token.encode()).hexdigest()[:12]}"


class EmergencyStopBody(BaseModel):
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


def _switch_emergency_stop(
    background_tasks: BackgroundTasks, org_id: Optional[str], actor: str, reason: Optional[str] = None
) -> dict:
    """Stop (with a reason) or resume one org, or the platform (``org_id=None``); audited and announced.

    A platform-wide switch is recorded and announced under ``ORG_ID``, the operator's own org.
    """
    if reason:
        reason = EmergencyStop().stop(org_id, reason, actor)["reason"]
        status = "stopped"
    else:
        status = "resumed" if EmergencyStop().resume(org_id) else "not_stopped"
    home = org_id or os.getenv("ORG_ID", "default")
    if status != "not_stopped":
        now = datetime.now(timezone.utc)
        entry = {
            "id": f"STOP-{now.strftime('%Y%m%d%H%M%S')}-{uuid4().hex[:6]}",
            "event": f"emergency_stop_{status}",
            "org_id": home,
            "scope": "org" if org_id else "global",
            "actor": actor,
            "reason": reason,
            "timestamp": now.isoformat(),
        }
        log.warning(entry["event"], org_id=home, scope=entry["scope"], actor=actor, reason=reason)
        try:
            incident_store.save_audit(home, entry["id"], entry)
        except Exception as exc:  # the switch itself is already in force
            log.error("emergency_stop_audit_failed", org_id=home, error=str(exc))
        background_tasks.add_task(_announce_emergency_stop, home, entry)
    stops = active_emergency_stops(org_id)
    return {"status": status, "org_id": org_id, "emergency_stop": bool(stops), "emergency_stops": stops}


async def _announce_emergency_stop(org_id: str, entry: dict) -> None:
    where = f"`{neutralise_backticks(org_id)}`" if entry["scope"] == "org" else "every organization"
    actor = neutralise_backticks(entry["actor"])
    if entry["reason"]:
        text = (
            f"🛑 *Emergency stop on* for {where}, by `{actor}`:\n{neutralise_backticks(entry['reason'])}\n\n"
            "The agent changes nothing, approved actions included, until it is resumed."
        )
    else:
        text = f"▶️ *Emergency stop lifted* for {where}, by `{actor}`."
    try:
        with org_credentials(org_id):
            await notifier.send_message(text, severity="critical" if entry["reason"] else "info")
    except Exception as exc:
        log.error("emergency_stop_announcement_failed", org_id=org_id, error=str(exc))


@app.post("/emergency-stop")
async def stop_platform(
    body: EmergencyStopBody, background_tasks: BackgroundTasks, authorization: Optional[str] = Header(None)
):
    """Stop the agent for every org, without a restart."""
    role = require_platform_admin(authorization)
    return _switch_emergency_stop(background_tasks, None, _credential_actor(authorization, role), body.reason)


@app.delete("/emergency-stop")
async def resume_platform(background_tasks: BackgroundTasks, authorization: Optional[str] = Header(None)):
    """Lift the global stop. An org's own stop and AGENT_EMERGENCY_STOP stay in force."""
    role = require_platform_admin(authorization)
    return _switch_emergency_stop(background_tasks, None, _credential_actor(authorization, role))


@app.post("/orgs/{org_id}/emergency-stop")
async def stop_org(
    org_id: str,
    body: EmergencyStopBody,
    background_tasks: BackgroundTasks,
    authorization: Optional[str] = Header(None),
):
    """Stop the agent for one org."""
    role = require_org_access(org_id, authorization, min_role="admin")
    return _switch_emergency_stop(background_tasks, org_id, _credential_actor(authorization, role), body.reason)


@app.delete("/orgs/{org_id}/emergency-stop")
async def resume_org(
    org_id: str, background_tasks: BackgroundTasks, authorization: Optional[str] = Header(None)
):
    """Lift the org's own stop. A global stop and AGENT_EMERGENCY_STOP stay in force."""
    role = require_org_access(org_id, authorization, min_role="admin")
    return _switch_emergency_stop(background_tasks, org_id, _credential_actor(authorization, role))


def _save_credentials(op, org_id: str, credentials, authorization: Optional[str]) -> dict:
    role = require_org_access(org_id, authorization, min_role="admin")
    try:
        return op(org_id, credentials, actor=_credential_actor(authorization, role))
    except CredentialValidationError as exc:
        raise HTTPException(status_code=422, detail={"errors": exc.errors}) from None


@app.put("/orgs/{org_id}/config")
async def save_org_config(
    org_id: str, body: OrgConfigBody, authorization: Optional[str] = Header(None)
):
    """Replace the org's stored credentials (BYOK — not platform operator keys)."""
    result = _save_credentials(org_config.save, org_id, body.credentials, authorization)
    return {"status": "saved", **result}


@app.patch("/orgs/{org_id}/config")
async def update_org_config(
    org_id: str, body: OrgConfigBody, authorization: Optional[str] = Header(None)
):
    """Set or rotate individual keys; a null or empty value removes that key. Other keys are kept."""
    result = _save_credentials(org_config.update, org_id, body.credentials, authorization)
    return {"status": "updated", **result}


@app.delete("/orgs/{org_id}/config")
async def delete_org_config(
    org_id: str,
    keys: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Revoke the org's stored credentials: all of them, or only ``?keys=A,B``."""
    role = require_org_access(org_id, authorization, min_role="admin")
    selected = [k.strip() for k in (keys or "").split(",") if k.strip()] or None
    result = org_config.delete(org_id, selected, actor=_credential_actor(authorization, role))
    return {"status": "deleted", **result}


@app.get("/orgs/{org_id}/config/audit")
async def org_config_audit(org_id: str, limit: int = 50, authorization: Optional[str] = Header(None)):
    """Credential change history: who, when, which keys (never values)."""
    require_org_access(org_id, authorization, min_role="admin")
    events = org_config.audit_events(org_id, limit=max(1, min(limit, 500)))
    return {"org_id": org_id, "total": len(events), "events": events}


@app.get("/orgs/{org_id}/config/status")
async def org_config_status(org_id: str, authorization: Optional[str] = Header(None)):
    """Which credentials are configured for this org (values never returned)."""
    require_org_access(org_id, authorization, min_role="viewer")
    return org_config.status(org_id)


@app.get("/orgs/{org_id}/containment")
async def list_containment(
    org_id: str, status: Optional[ContainmentStatus] = None, authorization: Optional[str] = Header(None)
):
    """Containment requests, newest first, each with its reverse command; ``?status=applied`` lists the active ones."""
    require_org_access(org_id, authorization, min_role="viewer")
    records = containment_records(incident_store.storage, org_id, status)
    return {"org_id": org_id, "total": len(records), "containment": records}


@app.post("/orgs/{org_id}/docs")
async def upload_doc_text(
    org_id: str, body: DocUploadBody, authorization: Optional[str] = Header(None)
):
    """Upload org documentation (runbooks, policies, playbooks) as text."""
    require_org_access(org_id, authorization, min_role="admin")
    try:
        key = org_docs.upload(org_id, body.path, body.content)
        return {"status": "uploaded", "org_id": org_id, "path": body.path, "storage_key": key}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/orgs/{org_id}/docs/upload")
async def upload_doc_file(
    org_id: str,
    path: str,
    file: UploadFile = File(...),
    authorization: Optional[str] = Header(None),
):
    """Upload org documentation from a file."""
    require_org_access(org_id, authorization, min_role="admin")
    content = (await file.read()).decode("utf-8")
    try:
        key = org_docs.upload(org_id, path, content, file.content_type or "text/plain")
        return {"status": "uploaded", "org_id": org_id, "path": path, "storage_key": key}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/orgs/{org_id}/docs")
async def list_org_docs(
    org_id: str, prefix: str = "", authorization: Optional[str] = Header(None)
):
    """List org documentation files."""
    require_org_access(org_id, authorization, min_role="viewer")
    return {"org_id": org_id, "docs": org_docs.list_docs(org_id, prefix)}


@app.get("/orgs/{org_id}/docs/{doc_path:path}")
async def get_org_doc(
    org_id: str, doc_path: str, authorization: Optional[str] = Header(None)
):
    """Retrieve a single org documentation file."""
    require_org_access(org_id, authorization, min_role="viewer")
    content = org_docs.get(org_id, doc_path)
    if content is None:
        raise HTTPException(status_code=404, detail="Document not found")
    return {"org_id": org_id, "path": doc_path, "content": content}


@app.delete("/orgs/{org_id}/docs/{doc_path:path}")
async def delete_org_doc(
    org_id: str, doc_path: str, authorization: Optional[str] = Header(None)
):
    require_org_access(org_id, authorization, min_role="admin")
    if not org_docs.delete(org_id, doc_path):
        raise HTTPException(status_code=404, detail="Document not found")
    return {"status": "deleted", "org_id": org_id, "path": doc_path}


def _parse_json_body(body: Union[bytes, str]) -> Dict[str, Any]:
    """
    Parse a webhook request body as a JSON object.

    Args:
        body: Raw request body

    Returns:
        The parsed JSON object

    Raises:
        HTTPException: 400 if the body is not valid JSON or not a JSON object
    """
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="JSON object required")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="JSON object required")
    return data


@app.post("/webhook/github")
@_release_claim_on_failure
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: str = Header(None),
    x_hub_signature_256: str = Header(None),
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
    x_github_delivery: str = Header(None, alias="X-GitHub-Delivery"),
):
    body = await request.body()

    bound_org = _require_webhook_auth(
        body, x_hub_signature_256, claimed_org=x_org_id, timestamp=x_webhook_timestamp
    )
    duplicate = _duplicate_delivery(bound_org, x_org_id, "github", x_github_delivery)
    if duplicate is not None:
        return duplicate

    payload = _parse_json_body(body)

    if x_github_event == "workflow_run":
        run = payload.get("workflow_run", {})
        if run.get("conclusion") == "failure":
            context = {
                "type": "cicd",
                "source": "github_actions",
                "org_id": x_org_id or os.getenv("GITHUB_ORG", os.getenv("ORG_ID", "default")),
                "repo": payload.get("repository", {}).get("full_name"),
                "run_id": run.get("id"),
                "workflow_name": run.get("name"),
                "branch": run.get("head_branch"),
                "commit": run.get("head_sha", "")[:8],
                "html_url": run.get("html_url"),
            }
            incident_id = await _enqueue_webhook_incident(bound_org, context)
            return {"status": "queued", "type": "cicd", "incident_id": incident_id}

    if x_github_event == "pull_request":
        action = payload.get("action")
        if action in ("opened", "reopened", "synchronize", "ready_for_review"):
            pr = payload.get("pull_request") or {}
            if pr.get("draft"):
                return {"status": "ignored", "reason": "draft_pr"}
            context = {
                "type": "code_review",
                "source": "github",
                "scm_platform": "github",
                "org_id": x_org_id or os.getenv("GITHUB_ORG", os.getenv("ORG_ID", "default")),
                "repo": payload.get("repository", {}).get("full_name"),
                "change_id": str(pr.get("number") or ""),
                "pr_number": pr.get("number"),
                "title": pr.get("title"),
                "author": (pr.get("user") or {}).get("login"),
                "html_url": pr.get("html_url"),
                "base_ref": (pr.get("base") or {}).get("ref"),
                "head_ref": (pr.get("head") or {}).get("ref"),
                "labels": {"pull_request": "true", "code_review": "true"},
            }
            incident_id = await _enqueue_webhook_incident(bound_org, context)
            return {"status": "queued", "type": "code_review", "incident_id": incident_id}

    return {"status": "ignored", "event": x_github_event}


def _alert_context(alert: dict, source: str, x_org_id: Optional[str]) -> dict:
    """Incident context for one Alertmanager-format alert (also sent by Grafana)."""
    labels = alert.get("labels") or {}
    annotations = alert.get("annotations") or {}
    alertname = labels.get("alertname", "")
    return {
        "type": _classify_alert(alertname, labels),
        "source": source,
        "org_id": x_org_id or labels.get("org_id") or os.getenv("ORG_ID", "default"),
        "alertname": alertname,
        "severity": labels.get("severity", "warning"),
        "namespace": labels.get("namespace"),
        "pod": labels.get("pod"),
        "service": labels.get("service"),
        "node": labels.get("node"),
        "summary": annotations.get("summary", ""),
        "description": annotations.get("description", ""),
        "starts_at": alert.get("startsAt"),
        "generator_url": alert.get("generatorURL"),
        "logql": annotations.get("logql") or annotations.get("loki_query"),
        "labels": labels,
    }


async def _enqueue_alert(
    alert: dict, context: dict, queued: list, duplicates: list, bound_org: Optional[str] = None
) -> None:
    """Enqueue one firing alert unless it repeats a recent notification (#124)."""
    org = _org_id(context)
    _authorize_webhook_org(bound_org, org)
    incident_id = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid4().hex[:6]}"
    claimed, existing = alert_deduper.claim(org, alert, incident_id)
    if not claimed:
        duplicates.append(existing)
        return
    try:
        queued.append(await enqueue_incident(context, incident_id=incident_id))
    except Exception:
        alert_deduper.release(org, alert)
        raise


def _alert_response(queued: list, duplicates: list) -> dict:
    response = {"status": "queued" if queued or not duplicates else "duplicate", "incident_ids": queued}
    if duplicates:
        response["duplicate_of"] = duplicates
    return response


@app.post("/webhook/alertmanager")
async def alertmanager_webhook(
    request: Request,
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_hub_signature_256: str = Header(None),
    x_webhook_signature: str = Header(None, alias="X-Webhook-Signature"),
    authorization: str = Header(None),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
):
    """Alertmanager alerts. Auth: HMAC signature or `Authorization: Bearer <WEBHOOK_SECRET>`."""
    body = await request.body()
    bound_org = _require_webhook_auth(
        body,
        signature=x_hub_signature_256 or x_webhook_signature,
        static_token=bearer_token(authorization),
        claimed_org=x_org_id,
        timestamp=x_webhook_timestamp,
    )

    payload = _parse_json_body(body)
    queued, duplicates = [], []

    firing = [
        (alert, _alert_context(alert, "alertmanager", x_org_id))
        for alert in payload.get("alerts", [])
        if alert.get("status") == "firing"
    ]
    for _alert, context in firing:  # check every alert before queueing any
        _authorize_webhook_org(bound_org, _org_id(context))
    for alert, context in firing:
        await _enqueue_alert(alert, context, queued, duplicates, bound_org)

    return _alert_response(queued, duplicates)


@app.post("/webhook/grafana")
async def grafana_webhook(
    request: Request,
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_hub_signature_256: str = Header(None),
    x_webhook_signature: str = Header(None, alias="X-Webhook-Signature"),
    authorization: str = Header(None),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
):
    """Grafana Alerting webhook contact point.

    Auth: `Authorization: Bearer <WEBHOOK_SECRET>` (set in the contact point's
    Authorization header settings) or an HMAC signature.
    """
    body = await request.body()
    bound_org = _require_webhook_auth(
        body,
        signature=x_hub_signature_256 or x_webhook_signature,
        static_token=bearer_token(authorization),
        claimed_org=x_org_id,
        timestamp=x_webhook_timestamp,
    )

    payload = _parse_json_body(body)
    queued, duplicates = [], []

    firing = []
    for alert in payload.get("alerts", []):
        if alert.get("status") != "firing":
            continue
        context = _alert_context(alert, "grafana", x_org_id)
        context.update(
            {
                "dashboard_url": alert.get("dashboardURL"),
                "panel_url": alert.get("panelURL"),
                "alert_values": alert.get("values"),
                "runbook_url": (alert.get("annotations") or {}).get("runbook_url"),
            }
        )
        _authorize_webhook_org(bound_org, _org_id(context))  # check all before queueing any
        firing.append((alert, context))
    for alert, context in firing:
        await _enqueue_alert(alert, context, queued, duplicates, bound_org)

    return _alert_response(queued, duplicates)


@app.post("/webhook/gitlab")
@_release_claim_on_failure
async def gitlab_webhook(
    request: Request,
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_gitlab_event: str = Header(None, alias="X-Gitlab-Event"),
    x_gitlab_token: str = Header(None, alias="X-Gitlab-Token"),
    x_hub_signature_256: str = Header(None),
    x_webhook_signature: str = Header(None, alias="X-Webhook-Signature"),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
    x_gitlab_event_uuid: str = Header(None, alias="X-Gitlab-Event-UUID"),
):
    """GitLab pipeline failures and merge-request events for code review."""
    body = await request.body()
    bound_org = _require_webhook_auth(
        body,
        signature=x_hub_signature_256 or x_webhook_signature,
        static_token=x_gitlab_token,
        claimed_org=x_org_id,
        timestamp=x_webhook_timestamp,
    )
    duplicate = _duplicate_delivery(bound_org, x_org_id, "gitlab", x_gitlab_event_uuid)
    if duplicate is not None:
        return duplicate

    payload = _parse_json_body(body)
    event = (x_gitlab_event or payload.get("object_kind") or "").lower()

    if event in ("merge request hook", "merge_request"):
        attrs = payload.get("object_attributes") or {}
        action = (attrs.get("action") or "").lower()
        if action in ("open", "reopen") or (action == "update" and "oldrev" in attrs):
            if (attrs.get("state") or "").lower() in ("closed", "merged"):
                return {"status": "ignored", "reason": "closed_mr"}
            if attrs.get("work_in_progress") or attrs.get("draft"):
                return {"status": "ignored", "reason": "draft_mr"}
            project = payload.get("project") or {}
            context = {
                "type": "code_review",
                "source": "gitlab",
                "scm_platform": "gitlab",
                "org_id": x_org_id or os.getenv("ORG_ID", "default"),
                "repo": str(project.get("id") or project.get("path_with_namespace") or ""),
                "change_id": str(attrs.get("iid") or ""),
                "mr_iid": attrs.get("iid"),
                "title": attrs.get("title"),
                "author": (payload.get("user") or {}).get("username"),
                "html_url": attrs.get("url"),
                "base_ref": attrs.get("target_branch"),
                "head_ref": attrs.get("source_branch"),
                "head_sha": (attrs.get("last_commit") or {}).get("id"),
                "labels": {"merge_request": "true", "code_review": "true"},
            }
            incident_id = await _enqueue_webhook_incident(bound_org, context)
            return {"status": "queued", "type": "code_review", "incident_id": incident_id}

    if event in ("pipeline hook", "pipeline"):
        attrs = payload.get("object_attributes") or {}
        if attrs.get("status") == "failed":
            project = payload.get("project") or {}
            context = {
                "type": "cicd",
                "source": "gitlab_ci",
                "org_id": x_org_id or os.getenv("ORG_ID", "default"),
                "project_id": str(project.get("id") or ""),
                "pipeline_id": attrs.get("id"),
                "labels": {"cicd_platform": "gitlab"},
            }
            incident_id = await _enqueue_webhook_incident(bound_org, context)
            return {"status": "queued", "type": "cicd", "incident_id": incident_id}

    return {"status": "ignored", "event": event}


@app.post("/webhook/bitbucket")
@_release_claim_on_failure
async def bitbucket_webhook(
    request: Request,
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_event_key: str = Header(None, alias="X-Event-Key"),
    x_hub_signature_256: str = Header(None),
    x_webhook_signature: str = Header(None, alias="X-Webhook-Signature"),
    x_hub_signature: str = Header(None, alias="X-Hub-Signature"),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
    x_request_uuid: str = Header(None, alias="X-Request-UUID"),
):
    """Bitbucket Cloud pull-request events for code review."""
    body = await request.body()
    bound_org = _require_webhook_auth(
        body,
        x_hub_signature_256 or x_webhook_signature or x_hub_signature,
        claimed_org=x_org_id,
        timestamp=x_webhook_timestamp,
    )
    duplicate = _duplicate_delivery(bound_org, x_org_id, "bitbucket", x_request_uuid)
    if duplicate is not None:
        return duplicate

    payload = _parse_json_body(body)
    event = (x_event_key or "").lower()
    if event in ("pullrequest:created", "pullrequest:updated"):
        pr = payload.get("pullrequest") or {}
        if pr.get("draft") or (pr.get("state") or "").upper() == "DRAFT":
            return {"status": "ignored", "reason": "draft_pr"}
        if (pr.get("state") or "").upper() != "OPEN":
            return {"status": "ignored", "reason": "closed_pr"}
        repo = payload.get("repository") or {}
        workspace = (repo.get("workspace") or {}).get("slug") or ""
        slug = repo.get("slug") or repo.get("name") or ""
        full = f"{workspace}/{slug}" if workspace and slug else slug
        context = {
            "type": "code_review",
            "source": "bitbucket",
            "scm_platform": "bitbucket",
            "org_id": x_org_id or os.getenv("ORG_ID", "default"),
            "repo": full,
            "change_id": str(pr.get("id") or ""),
            "pr_number": pr.get("id"),
            "title": pr.get("title"),
            "author": (pr.get("author") or {}).get("display_name"),
            "html_url": (pr.get("links") or {}).get("html", {}).get("href"),
            "base_ref": ((pr.get("destination") or {}).get("branch") or {}).get("name"),
            "head_ref": ((pr.get("source") or {}).get("branch") or {}).get("name"),
            "head_sha": ((pr.get("source") or {}).get("commit") or {}).get("hash"),
            "labels": {"pull_request": "true", "code_review": "true"},
        }
        if not context["change_id"] or not context["repo"]:
            return {"status": "ignored", "reason": "missing_pr_fields"}
        incident_id = await _enqueue_webhook_incident(bound_org, context)
        return {"status": "queued", "type": "code_review", "incident_id": incident_id}

    return {"status": "ignored", "reason": "unsupported_event", "event": event}


_PD_TRIGGER_EVENTS = ("incident.triggered", "incident.reopened")
_AGENT_INCIDENT_KEY = re.compile(r"^(?:INC-\d{8,}|mcp-)")


def _pagerduty_signatures(header: Optional[str]) -> List[str]:
    """PagerDuty V3 sends ``v1=<hex>`` entries, comma-separated while a secret rotates."""
    return [part.strip()[3:] for part in (header or "").split(",") if part.strip().startswith("v1=")]


def _verify_pagerduty(body: bytes, header: Optional[str], secret: str) -> bool:
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return any(_signatures_equal(expected, sig) for sig in _pagerduty_signatures(header))


@app.post("/webhook/pagerduty")
async def pagerduty_webhook(
    request: Request,
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_pagerduty_signature: str = Header(None, alias="X-PagerDuty-Signature"),
    authorization: str = Header(None),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
):
    """PagerDuty V3 webhook subscription: triggered or reopened incidents become agent incidents (#17).

    Auth: the subscription's signing secret (``PAGERDUTY_WEBHOOK_SECRET``, globally or per
    org with PUT /orgs/{org}/config), or otherwise the usual WEBHOOK_SECRET rules
    (``Authorization: Bearer`` custom header). Incidents the agent itself escalated
    to PagerDuty are ignored so the two never loop.
    """
    body = await request.body()
    bound_org: Optional[str] = None
    org_secret = _org_secret(x_org_id, "PAGERDUTY_WEBHOOK_SECRET") if x_org_id else ""
    platform_secret = os.getenv("PAGERDUTY_WEBHOOK_SECRET", "")
    if org_secret:
        if not _verify_pagerduty(body, x_pagerduty_signature, org_secret):
            raise HTTPException(status_code=401, detail="Invalid PagerDuty signature")
        bound_org = x_org_id
    elif platform_secret and x_pagerduty_signature:
        if not _verify_pagerduty(body, x_pagerduty_signature, platform_secret):
            raise HTTPException(status_code=401, detail="Invalid PagerDuty signature")
    elif platform_secret and not get_webhook_secret():
        raise HTTPException(status_code=401, detail="PagerDuty signature required")
    else:
        bound_org = _require_webhook_auth(
            body,
            static_token=bearer_token(authorization),
            claimed_org=x_org_id,
            timestamp=x_webhook_timestamp,
        )

    payload = _parse_json_body(body)
    event = payload.get("event") or {}
    event_type = str(event.get("event_type") or "")
    if event_type not in _PD_TRIGGER_EVENTS:
        return {"status": "ignored", "event": event_type}
    data = event.get("data") or {}
    service = data.get("service") or {}
    incident_key = str(data.get("incident_key") or "")
    if _AGENT_INCIDENT_KEY.match(incident_key) or (
        service.get("id") and service.get("id") == os.getenv("PAGERDUTY_SERVICE_ID")
        and os.getenv("PAGERDUTY_INGEST_AGENT_SERVICE", "false").lower() != "true"
    ):
        return {"status": "ignored", "reason": "agent_escalation"}

    title = str(data.get("title") or data.get("summary") or "PagerDuty incident")
    urgency = str(data.get("urgency") or "high").lower()
    labels = {
        "alertname": title[:200],
        "source": "pagerduty",
        "pagerduty_service": str(service.get("summary") or ""),
        "urgency": urgency,
    }
    context = {
        "type": _classify_alert(title, labels),
        "source": "pagerduty",
        "org_id": x_org_id or os.getenv("ORG_ID", "default"),
        "alertname": title,
        "severity": "critical" if urgency == "high" else "warning",
        "service": service.get("summary"),
        "summary": title,
        "description": str((data.get("body") or {}).get("details") or data.get("description") or "")[:4000],
        "pagerduty_incident_id": data.get("id"),
        "pagerduty_incident_number": data.get("number"),
        "pagerduty_priority": (data.get("priority") or {}).get("summary"),
        "html_url": data.get("html_url"),
        "starts_at": data.get("created_at") or event.get("occurred_at"),
        "labels": labels,
    }
    # PagerDuty retries deliveries: one agent incident per PagerDuty incident (re)trigger.
    alert = {"fingerprint": f"pagerduty:{data.get('id')}", "startsAt": event.get("occurred_at") or ""}
    queued, duplicates = [], []
    await _enqueue_alert(alert, context, queued, duplicates, bound_org)
    return _alert_response(queued, duplicates)


async def _queue_cloud_alert(
    parse: Callable[[Dict[str, Any]], CloudAlert], payload: dict, org: str, bound_org: Optional[str]
) -> dict:
    try:
        alert = parse(payload)
    except PayloadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if alert.ignored is not None:
        return {"status": "ignored", **alert.ignored}
    queued, duplicates = [], []
    context = {**alert.context, "org_id": org}
    await _enqueue_alert(alert.identity, context, queued, duplicates, bound_org)
    return _alert_response(queued, duplicates)


@app.post("/webhook/datadog")
async def datadog_webhook(
    request: Request,
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_hub_signature_256: str = Header(None),
    x_webhook_signature: str = Header(None, alias="X-Webhook-Signature"),
    authorization: str = Header(None),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
):
    """Datadog webhook with the custom payload from docs/PLATFORM_SUPPORT.md.

    Auth: `Authorization: Bearer <WEBHOOK_SECRET>` (a custom header) or an HMAC signature.
    """
    body = await request.body()
    bound_org = _require_webhook_auth(
        body,
        signature=x_hub_signature_256 or x_webhook_signature,
        static_token=bearer_token(authorization),
        claimed_org=x_org_id,
        timestamp=x_webhook_timestamp,
    )
    org = x_org_id or os.getenv("ORG_ID", "default")
    _authorize_webhook_org(bound_org, org)
    return await _queue_cloud_alert(datadog_alert, _parse_json_body(body), org, bound_org)


@app.post("/webhook/cloudwatch")
async def cloudwatch_webhook(
    request: Request,
    token: str = Query(None),
    org_id: str = Query(None),
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_hub_signature_256: str = Header(None),
    x_webhook_signature: str = Header(None, alias="X-Webhook-Signature"),
    authorization: str = Header(None),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
):
    """CloudWatch alarms from an SNS topic, whose subscription is confirmed here.

    Auth: `?token=<WEBHOOK_SECRET>` (SNS cannot send headers), a bearer token or an HMAC
    signature, and then the SNS signature of the message itself.
    """
    body = await request.body()
    claimed_org = x_org_id or org_id
    bound_org = _require_webhook_auth(
        body,
        signature=x_hub_signature_256 or x_webhook_signature,
        static_token=token or bearer_token(authorization),
        claimed_org=claimed_org,
        timestamp=x_webhook_timestamp,
    )
    org = claimed_org or os.getenv("ORG_ID", "default")
    _authorize_webhook_org(bound_org, org)

    message = _parse_json_body(body)
    if not sns.is_sns_message(message):
        raise HTTPException(
            status_code=400,
            detail="Not an SNS message: turn raw message delivery off for the SNS subscription",
        )
    try:
        await sns.verify_message(message)
    except sns.SnsMessageError as exc:
        log.warning("sns_message_refused", reason=str(exc))
        raise HTTPException(status_code=401, detail="Invalid SNS signature") from None
    except sns.SnsUnavailableError as exc:  # SNS retries a 5xx, but not a 4xx
        log.warning("sns_certificate_unavailable", reason=str(exc))
        raise HTTPException(status_code=503, detail="SNS signing certificate unavailable") from None

    if message["Type"] == "SubscriptionConfirmation":
        try:
            await sns.confirm_subscription(message)
        except sns.SnsUnavailableError as exc:
            log.warning("sns_confirmation_failed", topic_arn=message["TopicArn"], reason=str(exc))
            raise HTTPException(status_code=502, detail="SNS did not confirm the subscription") from None
        log.info("sns_subscription_confirmed", topic_arn=message["TopicArn"], org_id=org)
        return {"status": "confirmed", "topic_arn": message["TopicArn"]}
    if message["Type"] == "UnsubscribeConfirmation":
        return {"status": "ignored", "reason": "unsubscribe_confirmation"}
    return await _queue_cloud_alert(cloudwatch_alert, message, org, bound_org)


@app.post("/webhook/azure-monitor")
async def azure_monitor_webhook(
    request: Request,
    token: str = Query(None),
    org_id: str = Query(None),
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_hub_signature_256: str = Header(None),
    x_webhook_signature: str = Header(None, alias="X-Webhook-Signature"),
    authorization: str = Header(None),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
):
    """Azure Monitor action group webhook with the common alert schema.

    Auth: `?token=<WEBHOOK_SECRET>` (action groups cannot send headers), a bearer token or
    an HMAC signature. The query token wins: a secure webhook sends its own bearer token.
    """
    body = await request.body()
    claimed_org = x_org_id or org_id
    bound_org = _require_webhook_auth(
        body,
        signature=x_hub_signature_256 or x_webhook_signature,
        static_token=token or bearer_token(authorization),
        claimed_org=claimed_org,
        timestamp=x_webhook_timestamp,
    )
    org = claimed_org or os.getenv("ORG_ID", "default")
    _authorize_webhook_org(bound_org, org)
    return await _queue_cloud_alert(azure_monitor_alert, _parse_json_body(body), org, bound_org)


@app.post("/webhook/manual")
@_release_claim_on_failure
async def manual_trigger(
    request: Request,
    x_org_id: str = Header(None, alias="X-Org-ID"),
    x_hub_signature_256: str = Header(None),
    x_webhook_signature: str = Header(None, alias="X-Webhook-Signature"),
    x_webhook_timestamp: str = Header(None, alias="X-Webhook-Timestamp"),
):
    body = await request.body()
    context = _parse_json_body(body)
    claimed = x_org_id or (context.get("org_id") if isinstance(context, dict) else None)
    bound_org = _require_webhook_auth(
        body,
        x_hub_signature_256 or x_webhook_signature,
        claimed_org=claimed if isinstance(claimed, str) else None,
        timestamp=x_webhook_timestamp,
    )

    duplicate = _duplicate_delivery(
        bound_org,
        claimed if isinstance(claimed, str) else None,
        "manual-signature",
        x_hub_signature_256 or x_webhook_signature,
        ttl=timestamp_age_sec(),
    )
    if duplicate is not None:
        return duplicate

    if "type" not in context:
        raise HTTPException(status_code=400, detail="'type' field required")

    context["source"] = "manual"
    if x_org_id:
        context["org_id"] = x_org_id
    incident_id = await _enqueue_webhook_incident(bound_org, context)
    return {"status": "queued", "incident_id": incident_id, "context": context}


def _slack_response_url(value: Any) -> Optional[httpx.URL]:
    """The click's ``response_url`` if it is Slack's, else None: an unsigned payload can name any host."""
    if value is None:
        return None
    try:
        url = httpx.URL(value)
    except (TypeError, ValueError, httpx.InvalidURL):
        url = None
    if (
        url is None
        or url.scheme != "https"
        or url.raw_host not in (b"hooks.slack.com", b"hooks.slack-gov.com")
        or url.userinfo
        or url.port not in (None, 443)
    ):
        log.warning("slack_response_url_refused")
        return None
    return url


def _slack_literal(value: str) -> str:
    """``value`` redacted and escaped, so it adds no mention, labelled link or end of a code span."""
    return html.escape(scrub_text(value), quote=False).replace("`", "\uff40")


async def _post_slack_reply(url: httpx.URL, reply: dict) -> None:
    """Post a button reply. A failure is only logged: the approved work is queued behind this."""
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
            response = await client.post(url, json=reply)
        if not response.is_success:
            log.warning("slack_reply_failed", status_code=response.status_code)
    except Exception as exc:  # its message can contain the URL, which lets anyone post
        log.warning("slack_reply_failed", error_type=type(exc).__name__)


@app.post("/slack/action")
async def slack_action(
    request: Request,
    background_tasks: BackgroundTasks,
    x_slack_signature: str = Header(None, alias="X-Slack-Signature"),
    x_slack_request_timestamp: str = Header(None, alias="X-Slack-Request-Timestamp"),
):
    """Handle a button click; Slack shows a reply to a Block Kit button only through its ``response_url``."""
    work = BackgroundTasks()
    response = await _handle_slack_action(request, work, x_slack_signature, x_slack_request_timestamp)

    from urllib.parse import parse_qs
    payload = json.loads(parse_qs((await request.body()).decode()).get("payload", ["{}"])[0])
    url = _slack_response_url(payload.get("response_url"))
    if url is not None:
        action_id = payload.get("actions", [{}])[0].get("action_id", "")
        reply = {
            # Only a default: a refused or expired click's reply brings its own response_type, which wins.
            "response_type": "in_channel" if action_id in ("approve_action", "reject_action") else "ephemeral",
            "replace_original": False,
            **json.loads(response.body),
        }
        background_tasks.add_task(_post_slack_reply, url, reply)
        response = Response(status_code=200)
    background_tasks.add_task(work)
    return response


def _require_slack_signature(
    body: bytes, claimed_org: Optional[str], timestamp: Optional[str], signature: Optional[str]
) -> None:
    """Refuse a request that Slack did not sign.

    An org with its own Slack app signs with its own secret; the platform secret
    is not accepted for that org (#61).
    """
    org_signing_secret = _org_secret(claimed_org, "SLACK_SIGNING_SECRET") if claimed_org else ""
    signing_secret = org_signing_secret or get_slack_signing_secret()
    if signing_secret:
        if not verify_slack_signature(
            body, timestamp, signature, signing_secret=signing_secret
        ):
            raise HTTPException(status_code=401, detail="Invalid Slack signature")
    elif not slack_auth_disabled():
        # No signing secret configured: fail closed unless explicitly opted out (#64).
        raise HTTPException(
            status_code=503,
            detail=(
                "Slack request verification is not configured. Set SLACK_SIGNING_SECRET "
                "(or SLACK_AUTH_DISABLED=true for local development)."
            ),
        )


async def _handle_slack_action(
    request: Request,
    background_tasks: BackgroundTasks,
    x_slack_signature: str = Header(None, alias="X-Slack-Signature"),
    x_slack_request_timestamp: str = Header(None, alias="X-Slack-Request-Timestamp"),
):
    body = await request.body()
    _require_slack_signature(body, _slack_claimed_org(body), x_slack_request_timestamp, x_slack_signature)

    from urllib.parse import parse_qs
    form = parse_qs(body.decode())
    payload = __import__("json").loads(form.get("payload", ["{}"])[0])

    action = payload.get("actions", [{}])[0]
    action_id = action.get("action_id", "")
    value = action.get("value", "")
    user = payload.get("user") or {}
    actor_id = str(user.get("id") or "")
    actor_name = str(user.get("username") or user.get("name") or "")

    if action_id == "approve_action":
        try:
            approval = json.loads(value)
            org_id = approval["org_id"]
            incident_id = approval["incident_id"]
            if not all(
                isinstance(item, str) and item.strip() for item in (org_id, incident_id)
            ):
                raise ValueError("Missing approval organisation or incident")
            cmd = base64.b64decode(approval["command"], validate=True).decode()
            if not cmd.strip():
                raise ValueError("Missing approval command")
        except (ValueError, TypeError, KeyError, binascii.Error):
            # Old buttons do not identify the org. Never guess a tenant for them.
            raise HTTPException(
                status_code=400,
                detail="Invalid approval; request a new approval with organisation context",
            ) from None
        approvers = _slack_approvers(org_id)
        if approvers and actor_id not in approvers:
            _record_slack_decision(org_id, incident_id, "denied", actor_id, actor_name, cmd)
            return JSONResponse(
                {
                    "response_type": "ephemeral",
                    "replace_original": False,
                    "text": (
                        f"⛔ <@{actor_id}> is not an approver for this organization; nothing was run. "
                        "Ask someone listed in SLACK_APPROVER_IDS."
                    ),
                }
            )
        if not approvers:
            log.warning(
                "Slack approval accepted without an approver allowlist; set SLACK_APPROVER_IDS",
                org_id=org_id,
                approver_id=actor_id,
            )
        expires_at = reference_expiry(cmd)
        message = _slack_message(payload)
        expired = ""
        if expires_at is None and message is not None and message_too_old(message[1]):
            expired = "This request is too old to approve; nothing was run by this click"
        elif expires_at is not None and time.time() >= expires_at:
            expired = f"This approval expired at {format_utc(expires_at)}; nothing was run"
        if expired:
            _record_slack_decision(org_id, incident_id, "expired", actor_id, actor_name, cmd)
            return JSONResponse(
                {
                    "response_type": "ephemeral",
                    "replace_original": False,
                    "text": f"⌛ {expired}. Ask the agent to request it again.",
                }
            )
        refusal = _claim_approval(org_id, cmd, message, actor_id)
        if refusal:
            _record_slack_decision(org_id, incident_id, "denied", actor_id, actor_name, cmd)
            return JSONResponse(
                {"response_type": "ephemeral", "replace_original": False, "text": refusal}
            )
        _record_slack_decision(org_id, incident_id, "approved", actor_id, actor_name, cmd)
        background_tasks.add_task(
            agent.execute_approved_action,
            incident_id,
            cmd,
            org_id=org_id,
            approved_by={"slack_user_id": actor_id, "slack_user_name": actor_name},
        )
        return JSONResponse(
            {
                "text": (
                    f"✅ Approved by <@{actor_id}>{late_approval_note(org_id, cmd)}. "
                    f"Executing: `{_slack_literal(cmd)}`"
                )
            }
        )

    elif action_id == "reject_action":
        try:
            rejection = json.loads(value)
            org_id = rejection["org_id"]
            incident_id = rejection["incident_id"]
            if not all(
                isinstance(item, str) and item.strip() for item in (org_id, incident_id)
            ):
                raise ValueError("Missing rejection organisation or incident")
            encoded_cmd = rejection.get("command")
            cmd = (
                base64.b64decode(encoded_cmd, validate=True).decode()
                if encoded_cmd
                else None
            )
            if cmd is not None and not cmd.strip():
                cmd = None
        except (ValueError, TypeError, KeyError, binascii.Error):
            # A rejection is a verdict on one organisation's incident. Without
            # that context there is nothing to record it against, and guessing
            # the tenant is how it ended up in the wrong one (#192).
            raise HTTPException(
                status_code=400,
                detail="Invalid rejection; request a new approval with organisation context",
            ) from None
        approvers = _slack_approvers(org_id)
        if approvers and actor_id not in approvers:
            _record_slack_decision(org_id, incident_id, "denied", actor_id, actor_name, cmd)
            return JSONResponse(
                {
                    "response_type": "ephemeral",
                    "replace_original": False,
                    "text": (
                        f"⛔ <@{actor_id}> is not an approver for this organization; nothing was escalated. "
                        "Ask someone listed in SLACK_APPROVER_IDS."
                    ),
                }
            )
        warning = _cancel_approval(org_id, cmd, _slack_message(payload), actor_id) if cmd else ""
        _record_slack_decision(org_id, incident_id, "rejected", actor_id, actor_name, cmd)
        if _escalation_ready():
            background_tasks.add_task(
                _escalate_rejection, org_id, incident_id, actor_id, actor_name, cmd
            )
            text = (
                f"❌ Rejected by <@{actor_id}>. Escalating {_slack_literal(incident_id)} "
                f"of {_slack_literal(org_id)} to on-call."
            )
        else:
            text = (
                f"❌ Rejected by <@{actor_id}>. Recorded against {_slack_literal(incident_id)} of "
                f"{_slack_literal(org_id)}; no escalation channel is configured, so nobody was paged."
            )
        return JSONResponse({"text": text + warning})

    return JSONResponse({"text": "Unknown action"})


@app.post("/slack/command")
async def slack_command(
    request: Request,
    background_tasks: BackgroundTasks,
    org_id: Optional[str] = None,
    x_slack_signature: str = Header(None, alias="X-Slack-Signature"),
    x_slack_request_timestamp: str = Header(None, alias="X-Slack-Request-Timestamp"),
):
    """``/deagent stop [reason]`` and ``/deagent resume`` for one org: ``?org_id=`` of the Request URL, or ORG_ID."""
    body = await request.body()
    org = org_id or os.getenv("ORG_ID", "default")
    _require_slack_signature(body, org, x_slack_request_timestamp, x_slack_signature)

    from urllib.parse import parse_qs
    form = parse_qs(body.decode())
    user_id = form.get("user_id", [""])[0]
    verb, _, reason = form.get("text", [""])[0].strip().partition(" ")
    verb = verb.lower()
    if verb not in ("stop", "resume"):
        text = "Usage: `/deagent stop [reason]` or `/deagent resume`"
    # Any member of the workspace can type a command, so no allowlist means nobody, unlike for a button.
    elif user_id not in _slack_approvers(org):
        log.warning("slack_command_refused", org_id=org, slack_user_id=user_id, verb=verb)
        text = "⛔ Only someone listed in SLACK_APPROVER_IDS can do this; nothing was changed."
    else:
        why = (reason.strip()[:500] or "No reason given") if verb == "stop" else None
        result = _switch_emergency_stop(background_tasks, org, f"slack:{user_id}", why)
        if verb == "stop":
            text = f"🛑 The agent is stopped for `{_slack_literal(org)}`."
        elif result["status"] == "resumed":
            text = f"▶️ The emergency stop of `{_slack_literal(org)}` is lifted."
        else:
            text = f"`{_slack_literal(org)}` has no emergency stop of its own."
        if verb == "resume" and result["emergency_stop"]:
            scopes = ", ".join(stop["scope"] for stop in result["emergency_stops"])
            text += f" ⚠️ The agent is still stopped: {scopes}."
    return JSONResponse({"response_type": "ephemeral", "text": text})


def _slack_message(payload: dict) -> Optional[Tuple[str, str]]:
    """Channel and timestamp of the message whose button was clicked, or None."""
    container = payload.get("container")
    if not isinstance(container, dict):
        return None
    channel_id, message_ts = container.get("channel_id"), container.get("message_ts")
    if not all(isinstance(item, str) and item for item in (channel_id, message_ts)):
        return None
    return channel_id, message_ts


def _claim_approval(
    org_id: str, command: str, message: Optional[Tuple[str, str]], actor_id: str
) -> Optional[str]:
    """Take an Approve click, or say why the request can no longer be approved."""
    is_reference = reference_expiry(command) is not None
    if not is_reference and message is None:
        return None
    try:
        with org_credentials(org_id):
            store = CommandApprovalStore()
            earlier = (
                store.rejection(command)
                if is_reference
                else store.decide_message(message, "approved", actor_id)
            )
    except Exception as exc:
        log.warning("approval_rejection_check_failed", org_id=org_id, error=str(exc))
        if is_reference:  # a rejected reference is spent, so it runs nothing anyway
            return None
        return "⚠️ This request could not be checked, so nothing was run by this click. Try again."
    if not earlier or earlier["decision"] != "rejected":
        return None
    return (
        f"⛔ <@{earlier['slack_user_id']}> rejected this request at {format_utc(earlier['at'])}; "
        "nothing was run by this click. Ask the agent to request it again."
    )


def _cancel_approval(
    org_id: str, command: str, message: Optional[Tuple[str, str]], actor_id: str
) -> str:
    """Stop later Approve clicks. Returns what the reply must add when that did not work."""
    expires_at = reference_expiry(command)
    cancelled = None
    try:
        with org_credentials(org_id):
            store = CommandApprovalStore()
            if expires_at is not None:
                cancelled = store.reject(command, actor_id)
            elif message is not None:
                earlier = store.decide_message(message, "rejected", actor_id)
                cancelled = not earlier or earlier["decision"] == "rejected"
    except Exception as exc:  # the rejection is still recorded and escalated
        log.error("approval_not_cancelled", org_id=org_id, error=str(exc))
    if cancelled or (expires_at is not None and time.time() >= expires_at):
        return ""
    if cancelled is None:
        until = "" if expires_at is None else f" until {format_utc(expires_at)}"
        return (
            " The approval could not be cancelled, so the request may still be open to an "
            f"Approve click{until}; click Reject again."
        )
    return (
        " The approval was already used or is no longer on record, so the change may already "
        "have run and this rejection did not stop it."
    )


def late_approval_note(org_id: str, command: str) -> str:
    try:
        requested_at = ApprovalExpiryNotices().requested_at(command, org_id)
    except Exception as exc:
        log.warning("approval_age_lookup_failed", error=str(exc))
        return ""
    if requested_at is None:
        return ""
    age = time.time() - requested_at
    if age < LATE_APPROVAL_SECONDS:
        return ""
    return f" (requested {format_duration(age)} ago; check it is still needed)"

def _escalation_ready() -> bool:
    """Whether ``escalate`` would actually reach someone.

    The reply must not promise a page that no channel can deliver: with no
    channels configured ``escalate`` returns ``{"escalated": False}`` without
    sending anything.
    """
    return bool(getattr(escalation_service, "enabled", False)) and bool(
        getattr(escalation_service, "channels", None)
    )


async def _escalate_rejection(
    org_id: str,
    incident_id: str,
    actor_id: str,
    actor_name: str,
    command: Optional[str],
) -> None:
    """Page on-call about a rejected approval.

    Runs after the reply, because Slack allows an action three seconds and the
    notifiers talk to the network. A failure here is logged and swallowed: the
    rejection is already recorded, and losing the page must not undo it.
    """
    who = actor_name or actor_id or "an unknown user"
    detail = scrub_text(command) if command else ""
    decision = EscalationDecision(
        should_escalate=True,
        reasons=["approval_rejected"],
        priority="high",
        summary=f"[DevOps Agent] Approval rejected by {who} — {incident_id}",
        description=(
            f"{who} rejected an approval request for incident {incident_id} "
            f"in organisation {org_id}."
            + (
                f"\n\nRejected command:\n```\n{detail}\n```"
                if detail
                else "\n\nThe rejected request carried no command."
            )
        ),
    )
    try:
        async with org_agent_credentials(org_id, agent, escalation_service):
            await escalation_service.escalate(decision, incident_id, org_id)
    except Exception as exc:  # a failed page must never undo a recorded decision
        log.error(
            "Slack rejection escalation failed",
            org_id=org_id,
            incident_id=incident_id,
            error=str(exc),
        )


def _slack_approvers(org_id: str) -> set:
    """Slack user IDs allowed to approve actions for ``org_id`` (empty = no allowlist).

    Read inside the org's credential scope, so SLACK_APPROVER_IDS can be set per
    org through PUT /orgs/{org_id}/config as well as globally.
    """
    with org_credentials(org_id):
        raw = os.getenv("SLACK_APPROVER_IDS", "")
    return {item.strip() for item in raw.split(",") if item.strip()}


def _record_slack_decision(
    org_id: str,
    incident_id: str,
    decision: str,
    actor_id: str,
    actor_name: str,
    command: Optional[str],
) -> None:
    """Keep who approved, rejected or was refused, and for which command."""
    now = datetime.now(timezone.utc)
    record = {
        "decision": decision,
        "slack_user_id": actor_id,
        "slack_user_name": actor_name,
        "org_id": org_id,
        "incident_id": incident_id,
        "command": command,
        "at": now.isoformat(),
    }
    log.info("Slack approval decision", **record)
    metrics.APPROVALS.labels(decision).inc()
    try:
        incident_store.save_log(
            org_id,
            incident_id,
            f"approval-{now.strftime('%Y%m%dT%H%M%S%f')}-{decision}.json",
            record,
        )
    except Exception as exc:  # recording must never block the decision itself
        log.warning("approval_record_failed", error=str(exc))
    record_containment_outcome(incident_store.storage, org_id, command, decision, now)


def _classify_alert(alertname: str, labels: dict) -> str:
    return classify_issue(alertname, labels)
