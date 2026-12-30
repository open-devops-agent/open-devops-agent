# API Reference

Base URL: `http://localhost:8000` (local) or your deployed agent URL.

All incident data is **org-scoped** and stored in cloud object storage (S3, MinIO, GCS, or Azure Blob).

---

## Authentication

| Endpoint group | Auth |
|----------------|------|
| `/health` | None (liveness probe; returns only `{"status": "ok"}`) |
| `/status` | `Authorization: Bearer <token>` with viewer role or above, the same as `/audit` |
| `/metrics` | None, or `Authorization: Bearer <METRICS_TOKEN>` when `METRICS_TOKEN` is set |
| `/audit`, `/orgs/{org_id}/config*`, `/orgs/{org_id}/containment`, `/orgs/{org_id}/docs*` | `Authorization: Bearer <token>`: `API_ADMIN_TOKEN` (any org) or the org's own token from `API_ORG_TOKENS`. See [Management API tokens](#management-api-tokens) |
| `/emergency-stop` | `Authorization: Bearer <API_ADMIN_TOKEN>`; an org's token gets **403** |
| `/orgs/{org_id}/emergency-stop` | The same as `/orgs/{org_id}/config`, with the admin role |
| `/webhook/github` | `X-Hub-Signature-256` keyed with `WEBHOOK_SECRET` (required; **503** if unset) |
| `/webhook/manual` | `X-Hub-Signature-256` **or** `X-Webhook-Signature` keyed with `WEBHOOK_SECRET` (required; **503** if unset) |
| `/webhook/alertmanager`, `/webhook/grafana` | HMAC signature as above, **or** `Authorization: Bearer <WEBHOOK_SECRET>` (Alertmanager and Grafana cannot sign bodies) |
| `/webhook/datadog` | The same as Alertmanager and Grafana |
| `/webhook/cloudwatch`, `/webhook/azure-monitor` | The same, **or** `?token=<WEBHOOK_SECRET>` in the URL (SNS and Azure action groups cannot send headers). CloudWatch messages must also carry a valid SNS signature |
| `/slack/action`, `/slack/command` | `X-Slack-Signature` + `X-Slack-Request-Timestamp` keyed with `SLACK_SIGNING_SECRET` (configured in Slack app settings; required, **503** if unset) |

### Management API tokens

```bash
API_ADMIN_TOKEN=<long random string>                 # platform operator: every org
API_ORG_TOKENS=acme-corp=<token-a>,globex=<token-b>  # each token: only its own org
```

```bash
curl -H "Authorization: Bearer $API_TOKEN" http://localhost:8000/orgs/acme-corp/config/status
```

| Situation | Response |
|---|---|
| No `API_ADMIN_TOKEN` and no `API_ORG_TOKENS` configured | **503**: the API fails closed |
| Missing, malformed (not `Bearer`) or unknown token | **401** with `WWW-Authenticate: Bearer` |
| Valid org token used for a different org | **403** |
| Admin token, or the org's own token | Handled normally |

`API_AUTH_DISABLED=true` turns these checks off for local development (a warning is logged at
startup). For `/audit` the org is `org_id` from the query string, or `ORG_ID` when omitted.
Tokens are compared in constant time. The MCP server's HTTP transports use their own
`MCP_AUTH_TOKEN` (see [README → Start the MCP server](../README.md#start-the-mcp-server)).

`X-Org-ID` on its own is **not** authentication: it selects the organization (see
[Org scoping](#org-scoping)) and is optional on every webhook. An org that has its own
webhook secret is the exception: see [Per-org webhook secrets](#per-org-webhook-secrets-multi-tenant).

### Webhook signatures

When `WEBHOOK_SECRET` is set, signed webhook endpoints require a hex HMAC-SHA256 of the
**raw request body**, keyed with `WEBHOOK_SECRET` and prefixed `sha256=`:

```bash
BODY='{"type":"k8s","namespace":"production"}'
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" | awk '{print $2}')"

curl -X POST http://localhost:8000/webhook/manual \
  -H "Content-Type: application/json" \
  -H "X-Hub-Signature-256: $SIG" \
  -d "$BODY"
```

- A missing, malformed, or mismatched signature is rejected with **401** `{"detail": "Invalid signature"}`.
- `/webhook/manual` and `/webhook/alertmanager` accept either header, but `X-Hub-Signature-256`
  **takes precedence**: if it is present and invalid, `X-Webhook-Signature` is not consulted and the
  request is rejected. `/webhook/github` accepts only `X-Hub-Signature-256`.
- `/webhook/alertmanager`, `/webhook/grafana`, `/webhook/datadog`, `/webhook/cloudwatch` and
  `/webhook/azure-monitor` also accept `Authorization: Bearer <WEBHOOK_SECRET>`, compared in constant
  time. A valid bearer token is accepted even if a signature header is also present.
- `/webhook/cloudwatch` and `/webhook/azure-monitor` also accept the secret as the query parameter
  `token`, which is used instead of the `Authorization` header when both are present, and the org as
  `org_id`, which is used when `X-Org-ID` is absent. The agent writes `token=***` in its access log.
- When `WEBHOOK_SECRET` is unset or empty, webhooks fail closed: requests are rejected with **503**
  `Webhook authentication is not configured...` (an org with its own secret still works, see below).
  The server still starts, and `/health` and `/metrics` are unaffected.
- `WEBHOOK_AUTH_DISABLED=true` accepts unsigned webhooks **only while `WEBHOOK_SECRET` is unset**, for
  local development; a warning is logged at startup. A configured secret is always verified, even if
  the opt-out is also set. `/slack/action` works the same way with `SLACK_SIGNING_SECRET` and
  `SLACK_AUTH_DISABLED`.

| Situation | Response |
|---|---|
| No secret configured and no opt-out | **503**, naming the variable to set |
| Secret configured, signature or token missing, malformed or wrong | **401** |
| Secret configured and the request verifies | Handled normally |

### Timestamped signatures and delivery replay

A signature over the body alone stays valid forever, so one captured request can be replayed
indefinitely and each replay queues another incident. Both mechanisms below are optional, and
neither changes the request a sender already makes.

**Timestamped signature.** Send `X-Webhook-Timestamp` (unix seconds) and sign
`{timestamp}.{body}` instead of the body:

```bash
TS=$(date +%s)
SIG="sha256=$(printf '%s' "$TS.$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" | awk '{print $2}')"

curl -X POST http://localhost:8000/webhook/manual \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Timestamp: $TS" \
  -H "X-Hub-Signature-256: $SIG" \
  -d "$BODY"
```

- A timestamp more than `WEBHOOK_TIMESTAMP_AGE_SEC` (default `300`) from the server clock, in
  either direction, is refused with **401** `{"detail": "Invalid signature"}`.
- The two schemes cannot be mixed: a body-only signature sent with an `X-Webhook-Timestamp`
  header does not match, and so does a timestamped signature sent without the header. That is
  what stops a timestamped signature from being downgraded back to a body signature.
- `/webhook/manual` remembers each signature for `WEBHOOK_TIMESTAMP_AGE_SEC` and answers a repeat **200**
  `{"status": "duplicate", ...}` with no `incident_id`. A body-only signature is the same every time, so
  sending the same body twice in that window queues one incident; a new timestamp makes it a new request.
- Set `WEBHOOK_REQUIRE_TIMESTAMP=true` to refuse body-only signatures outright. Leave it false
  while senders that cannot send the header are still in place.
- `/slack/action` is unaffected: it already signs `v0:{timestamp}:{body}`.

**Delivery-ID dedupe.** A sender that sends a delivery id has it remembered for
`WEBHOOK_DELIVERY_TTL_SEC` (default `86400`; `0` disables the check):

| Endpoint | Header |
|---|---|
| `/webhook/github` | `X-GitHub-Delivery` |
| `/webhook/gitlab` | `X-Gitlab-Event-UUID` |
| `/webhook/bitbucket` | `X-Request-UUID` |

A repeat is answered **200** `{"status": "duplicate", "source": "...", "delivery_id": "..."}`
and is not queued. The check runs **after** authentication, so a forged replay still gets **401**
and cannot mark an id as seen.

- `/webhook/manual` has no delivery id, so its signature itself is what is remembered, and only
  for `WEBHOOK_TIMESTAMP_AGE_SEC`. Without a timestamp that means the same signed request is
  handled once within the window rather than for a day.
- A sender that sends no delivery id is handled every time. Dropping those would break more than
  it protects.
- The ledger is keyed per organisation: the same delivery id from two orgs is two deliveries.
- Where the ledger lives is the same storage as alert dedupe, so a multi-worker deployment that
  already shares that storage shares this.

### Per-org webhook secrets (multi-tenant)

With one shared `WEBHOOK_SECRET`, anyone holding it can queue incidents for **any** org by setting
`X-Org-ID`, and those incidents run with that org's stored credentials. To bind webhooks to a tenant,
add a `WEBHOOK_SECRET` to the org's credentials. `PUT` replaces the org's whole stored set, so send the
org's other keys in the same request:

```bash
curl -X PUT http://localhost:8000/orgs/acme/config \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"credentials": {"WEBHOOK_SECRET": "acme-only-random-string", "GITHUB_TOKEN": "...", "...": "..."}}'
```

Then:

- Requests for `acme` must send `X-Org-ID: acme` and sign, or send a bearer or GitLab token, with
  **acme's** secret. The platform `WEBHOOK_SECRET` is refused for `acme` with **401**.
- Some routes also take the org without the header: `/webhook/manual` reads `"org_id": "acme"` in the
  body, and `/webhook/cloudwatch` and `/webhook/azure-monitor` read `org_id=acme` in the URL.
- A request authenticated with acme's secret can only queue work for `acme`. The header takes
  precedence over `org_id` in the body or in alert labels. Claiming another org with acme's secret fails with **401**.
- A request signed with the platform secret that would route an alert into `acme`, for example through an
  `org_id` alert label, is refused with **403**. In an Alertmanager or Grafana batch, every alert is
  checked before any is queued.
- Orgs without their own secret keep using the platform secret. Set `REQUIRE_ORG_WEBHOOK_SECRET=true`
  to refuse the platform secret for every org except the server's own `ORG_ID` (**403**).
- If org configuration can't be read from storage, webhooks fail closed with **503**.

`/slack/action` uses Slack's own scheme instead (`v0=` HMAC-SHA256 over
`v0:{timestamp}:{body}` keyed with `SLACK_SIGNING_SECRET`, rejecting timestamps more than
5 minutes from the server clock), and returns **401** `{"detail": "Invalid Slack signature"}`
on failure. When the org named in an approval button has its own `SLACK_SIGNING_SECRET` (stored with
`PUT /orgs/{org_id}/config`, for an org that uses its own Slack app), the callback must be signed with
that secret and the platform secret is refused.

---

## Org scoping

Set the organization in one of three ways (priority order):

1. `X-Org-ID` request header
2. `org_id` field in webhook JSON body
3. `ORG_ID` environment variable on the server (default: `default`)

All storage paths are prefixed with `{org_id}/`:

```text
{org_id}/audit/...
{org_id}/logs/...
{org_id}/docs/...
{org_id}/queue/...
{org_id}/checkpoints/...
```

---

## Endpoints

### `GET /metrics`

Prometheus text format metrics for the agent itself: incidents by type, source and outcome; incident
duration; queue depth; tool calls by tool and result; Slack approval decisions; Claude token usage;
fix-verification results; HTTP requests by route template and status; and the emergency-stop flag.
Labels never include incident IDs, orgs, repos or hosts. See
[Monitoring the agent](GRAFANA_PROMETHEUS.md#monitoring-the-agent-itself) for scrape config and alert rules.

When `METRICS_TOKEN` is set, requests without `Authorization: Bearer <METRICS_TOKEN>` get **401**.

---

### `GET /health`

Liveness and readiness probe. It needs no token, so it reveals nothing about configuration.

**Response 200:**

```json
{"status": "ok"}
```

### `GET /status`

Runtime status for operators. Needs a viewer, approver or admin token for the org (`org_id` query
parameter, default `ORG_ID`), the same as `/audit`. `version` is the running release, the same as
the version in the OpenAPI schema. `auto_apply` is the platform's setting; `auto_apply_effective`
is the org's: its `value`, its `source` (`platform` or `org`) and the `ceiling` that
`MAX_ORG_AUTO_APPLY` sets (see [Credential rotation](CREDENTIAL_ROTATION.md#values-that-would-reach-outside-the-org)).

**Response 200:**

```json
{
  "status": "ok",
  "version": "1.8.1",
  "auto_apply": "false",
  "auto_apply_effective": {"value": false, "source": "platform", "ceiling": false},
  "emergency_stop": false,
  "emergency_stops": [],
  "storage_provider": "memory",
  "org_id": "acme-corp",
  "queue_worker": true
}
```

`emergency_stops` lists every stop that holds for the org: see [Emergency stop](#emergency-stop).

---

### Emergency stop

While a stop holds, the agent still diagnoses incidents but changes nothing: mutating tools and approved
actions are refused. A pending approval stays open and can be used after the resume, until it expires.

| Stop | Scope | Switched with |
|---|---|---|
| `environment` | every org | `AGENT_EMERGENCY_STOP=true`; only a redeploy lifts it |
| `global` | every org | `POST` and `DELETE /emergency-stop` (platform admin) |
| `org` | one org | `POST` and `DELETE /orgs/{org_id}/emergency-stop` (org admin), or `/deagent` in [Slack](#post-slackcommand) |

The agent is stopped for an org while any of them holds. The state is kept in shared storage, so every worker
sees it at once and it survives a restart; with `STORAGE_PROVIDER=memory` it lives and dies with the process.
If it cannot be read, the agent counts as stopped (`"scope": "unknown"`).

```bash
curl -X POST http://localhost:8000/orgs/acme-corp/emergency-stop \
  -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
  -d '{"reason": "wrong rollbacks in prod"}'
```

`reason` is required (1 to 500 characters).

**Response 200:**

```json
{
  "status": "stopped",
  "org_id": "acme-corp",
  "emergency_stop": true,
  "emergency_stops": [
    {
      "scope": "org",
      "reason": "wrong rollbacks in prod",
      "stopped_by": "api:admin:5e0f9a1c2b3d",
      "stopped_at": "2026-06-17T12:00:00+00:00"
    }
  ]
}
```

`DELETE` answers with `status` `resumed`, or `not_stopped` when there was nothing to lift. `emergency_stop` stays
`true` while another stop still holds. `org_id` is `null` for the global stop.

Every stop and resume is written to the org's `/audit` (`event` is `emergency_stop_stopped` or
`emergency_stop_resumed`) and announced in its Slack channel. A global one goes to those of `ORG_ID`.

---

### `GET /audit`

Returns org-scoped incident audit history from cloud storage.

**Query parameters:**

| Param | Type | Default | Description |
|-------|------|---------|-------------|
| `org_id` | string | `ORG_ID` env | Organization to query |
| `limit` | int | `50` | Max events returned |

**Response 200:**

```json
{
  "org_id": "acme-corp",
  "events": [
    {
      "id": "INC-20260617120000-a1b2c3",
      "org_id": "acme-corp",
      "timestamp": "2026-06-17T12:00:00+00:00",
      "incident": { "type": "k8s", "namespace": "default" },
      "diagnosis": "Evidence: get_k8s_context showed OOMKilled...",
      "actions_taken": [{ "tool": "get_k8s_context", "result": {} }],
      "resolved": true,
      "grounding": { "grounded": true, "has_tool_evidence": true },
      "steps": 3,
      "escalated": false,
      "escalation_reasons": [],
      "duration_minutes": 4.2
    }
  ],
  "total": 1,
  "actions_applied": [
    {
      "event": "approved_action",
      "incident_id": "INC-20260617120000-a1b2c3",
      "command": "kubectl rollout restart deployment/api -n prod",
      "approved_by": { "slack_user_id": "U012ABC", "slack_user_name": "alice" },
      "outcome": "succeeded",
      "returncode": 0,
      "stdout": "deployment.apps/api restarted",
      "started_at": "2026-06-17T12:05:00+00:00",
      "finished_at": "2026-06-17T12:05:02+00:00",
      "duration_seconds": 1.8
    }
  ]
}
```

`actions_applied` lists what Slack-approved commands actually did, newest first. Each entry records who
approved it, the outcome (`succeeded`, `failed`, `blocked`, `emergency_stop` or `error`), the exit code,
the scrubbed output and the timing. `events` only shows that an approval was requested and decided.

When the agent cannot resolve an incident, audit entries include escalation metadata:

```json
{
  "escalated": true,
  "escalation_reasons": ["timeout_unresolved", "unresolved", "database_issue"],
  "duration_minutes": 12.5,
  "escalation": {
    "channels": {
      "slack": { "sent": true },
      "email": { "sent": true },
      "jira": { "created": true, "key": "OPS-456", "url": "https://..." },
      "zoho": { "created": true, "id": "12345" }
    }
  }
}
```

`"sent": false` means the message or email did not go out. See [ESCALATION.md](ESCALATION.md) for configuration.

---

## Organization documentation

Org docs (runbooks, policies, playbooks) are loaded into the agent context during incidents.

**Allowed file extensions:** `.md`, `.txt`, `.yaml`, `.yml`, `.json`, `.rst`

### `POST /orgs/{org_id}/docs`

Upload documentation as JSON.

**Request body:**

```json
{
  "path": "runbooks/k8s-oom.md",
  "content": "# OOM Runbook\n1. Check pod logs\n2. Increase memory limits"
}
```

**Response 200:**

```json
{
  "status": "uploaded",
  "org_id": "acme-corp",
  "path": "runbooks/k8s-oom.md",
  "storage_key": "acme-corp/docs/runbooks/k8s-oom.md"
}
```

**Response 400:** Invalid path or unsupported extension.

---

### `POST /orgs/{org_id}/docs/upload`

Upload documentation from a file (multipart form).

**Query parameters:**

| Param | Required | Description |
|-------|----------|-------------|
| `path` | Yes | Storage path, e.g. `runbooks/k8s-oom.md` |

**Form field:**

| Field | Type | Description |
|-------|------|-------------|
| `file` | file | Document content |

**Example:**

```bash
curl -H "Authorization: Bearer $API_TOKEN" -X POST "http://localhost:8000/orgs/acme-corp/docs/upload?path=runbooks/k8s-oom.md" \
  -F "file=@./runbooks/k8s-oom.md"
```

---

### `GET /orgs/{org_id}/docs`

List documentation files.

**Query parameters:**

| Param | Type | Description |
|-------|------|-------------|
| `prefix` | string | Filter by path prefix (optional) |

**Response 200:**

```json
{
  "org_id": "acme-corp",
  "docs": [
    { "path": "runbooks/k8s-oom.md", "key": "acme-corp/docs/runbooks/k8s-oom.md" }
  ]
}
```

---

### `GET /orgs/{org_id}/docs/{doc_path}`

Retrieve a single document.

**Response 200:**

```json
{
  "org_id": "acme-corp",
  "path": "runbooks/k8s-oom.md",
  "content": "# OOM Runbook\n..."
}
```

**Response 404:** Document not found.

---

### `DELETE /orgs/{org_id}/docs/{doc_path}`

Delete a document.

**Response 200:**

```json
{
  "status": "deleted",
  "org_id": "acme-corp",
  "path": "runbooks/k8s-oom.md"
}
```

---

## Containment

### `GET /orgs/{org_id}/containment`

Lists the org's [containment](THREAT_DETECTION.md#containment-approval-gated) requests, newest first, each
with the commands that reverse it. Needs a viewer, approver or admin token for the org. The list is never
cut short, so it has no `limit`.

**Query parameters:**

| Param | Type | Default | Description |
|-------|------|---------|-------------|
| `status` | string | every status | `applied` (active containment), `pending_approval`, `failed`, `skipped`, `rejected` or `expired` |

The MCP tool `list_containment` takes the same `status`, but defaults to `applied`.

**Response 200:**

```json
{
  "org_id": "acme-corp",
  "total": 1,
  "containment": [
    {
      "action": "disable_access_key",
      "action_id": "disable_access_key-5e0f9a1c",
      "incident_id": "INC-20260617120000-a1b2c3",
      "status": "applied",
      "description": "disable AWS key `[REDACTED_AWS_KEY]` of `ci-bot`",
      "target": { "provider": "aws", "user": "ci-bot", "access_key_id": "[REDACTED_AWS_KEY]" },
      "reverse": [
        "aws iam update-access-key --user-name ci-bot --access-key-id [REDACTED_AWS_KEY] --status Active",
        "aws iam delete-user-policy --user-name ci-bot --policy-name AgentRevokeOlderSessions"
      ],
      "reverse_note": "Run by a human: the agent never removes rules or deletes resources.",
      "requested_at": "2026-06-17T12:03:00+00:00",
      "applied_at": "2026-06-17T12:05:02+00:00"
    }
  ]
}
```

IP blocks also have `duration_hours` and, once applied, `expires_at`.

- **A `reverse` command that contains a `[REDACTED_…]` placeholder is incomplete.** Fill in the value
  before you run it.
- A change that someone reversed by hand stays `applied`, because the agent does not see that.

See [Listing active containment](THREAT_DETECTION.md#listing-active-containment) for where to find a
redacted value, which other statuses to check for active changes, and how long records are kept.

**Response 422:** Unknown `status`.

---

## Webhooks

All webhooks **enqueue** incidents asynchronously. The response is immediate; processing happens in the background queue worker.

Poll `GET /audit` after ~10–60 seconds to see results.

### `POST /webhook/pagerduty`

PagerDuty **V3 webhook subscription**. `incident.triggered` and `incident.reopened` become agent
incidents; every other event returns `200 {"status": "ignored"}`.

| Header | Required | Description |
|---|---|---|
| `X-PagerDuty-Signature` | Yes, when `PAGERDUTY_WEBHOOK_SECRET` is set | `v1=<hex HMAC-SHA256 of the body>`, comma-separated while a secret rotates |
| `X-Org-ID` | No | Org (custom header on the subscription). An org with its own `PAGERDUTY_WEBHOOK_SECRET` must be signed with it |
| `Authorization` | Without a PagerDuty secret | `Bearer <WEBHOOK_SECRET>`, the same as Alertmanager |

The context includes `pagerduty_incident_id`, `pagerduty_incident_number`, `pagerduty_priority`,
`service`, `html_url` and `severity` (`high` urgency → `critical`, otherwise `warning`). Incidents
on `PAGERDUTY_SERVICE_ID` or with an agent incident key are the agent's own escalations and are
ignored (`"reason": "agent_escalation"`). Redelivered triggers return `"status": "duplicate"`.

### `POST /webhook/manual`

Manually trigger an incident.

**Headers:**

| Header | Required | Description |
|--------|----------|-------------|
| `Content-Type` | Yes | `application/json` |
| `X-Hub-Signature-256` or `X-Webhook-Signature` | Yes (unless `WEBHOOK_AUTH_DISABLED=true` with no secret) | HMAC SHA-256 signature of the raw body (see [Webhook signatures](#webhook-signatures)) |
| `X-Org-ID` | No | Organization ID |

**Request body:**

| Field | Required | Description |
|-------|----------|-------------|
| `type` | **Yes** | `k8s`, `cicd`, `server`, `dockerfile`, `argocd`, `helm`, `terraform`, `cloud_aws`, `cloud_gcp`, `cloud_azure` |
| `namespace` | No | K8s namespace |
| `pod` | No | Pod name |
| `repo` | No | GitHub repo (`owner/repo`) |
| `run_id` | No | CI/CD run ID |
| `app_name` | No | ArgoCD application name |
| `description` | No | Human-readable description |
| `raw_logs` | No | Pre-collected logs |

**Example — K8s:**

```bash
curl -X POST http://localhost:8000/webhook/manual \
  -H "Content-Type: application/json" \
  -H "X-Org-ID: acme-corp" \
  -d '{
    "type": "k8s",
    "namespace": "production",
    "pod": "api-7d4f8b9c-xk2lp",
    "description": "Pod CrashLoopBackOff"
  }'
```

This unsigned example is accepted only with `WEBHOOK_AUTH_DISABLED=true` and no `WEBHOOK_SECRET`
(local development); otherwise add a signature header as shown under [Webhook signatures](#webhook-signatures).

**Response 200:**

```json
{
  "status": "queued",
  "incident_id": "INC-20260617120000-a1b2c3",
  "context": { "type": "k8s", "org_id": "acme-corp", ... }
}
```

**Response 400:** Missing `type` field.

**Response 401:** Missing or invalid webhook signature (when `WEBHOOK_SECRET` is set).

---

### `POST /webhook/grafana`

Receive Grafana Alerting notifications (webhook contact point). Same payload shape as Alertmanager,
plus Grafana fields.

**Headers:**

| Header | Required | Description |
|--------|----------|-------------|
| `Content-Type` | Yes | `application/json` |
| `Authorization` | Yes, or sign instead (unless `WEBHOOK_AUTH_DISABLED=true` with no secret) | `Bearer <WEBHOOK_SECRET>` — contact point → Optional settings → Authorization Header |
| `X-Hub-Signature-256` or `X-Webhook-Signature` | Alternative to `Authorization` | HMAC SHA-256 of the raw body |
| `X-Org-ID` | No | Organization ID (Grafana's numeric `orgId` is not used) |

Each `firing` alert is queued with `source: "grafana"`, the labels/annotations fields used for
Alertmanager, and `dashboard_url`, `panel_url`, `runbook_url`, `alert_values`, `starts_at`.

**Logs:** when `GRAFANA_URL` + `GRAFANA_LOKI_DATASOURCE_UID` (or `LOKI_URL`) are set, the agent attaches
`alert_logs` to the incident before diagnosis: up to 100 error-like lines from Loki, from 15 minutes
before `startsAt` (capped at 24 hours). The stream selector comes from the alert's `namespace`+`pod`,
`namespace`+`container`, `namespace`+`app`, `job`, `app`, `service_name`, `service` or `host` labels, in
that order; a `logql` annotation overrides it. The agent can run further LogQL with the read-only
`query_logs` tool.

**Response 200:** `{"status": "queued", "incident_ids": ["..."]}`

**Repeat notifications** (both alert endpoints): Alertmanager and Grafana re-send a firing alert every
group/repeat interval and from each HA replica. A delivery with the same `fingerprint` (or the same
labels when there is none) and the same `startsAt` within `ALERT_DEDUPE_WINDOW_SEC` (default 3600; `0`
disables) is not queued again; it is listed under `duplicate_of` with the original incident ID. If every
firing alert was a repeat, `status` is `"duplicate"`. A new `startsAt` (the alert resolved and fired
again) is a new incident. An alert whose incident could not be saved (**500**) is not remembered, so the
sender's retry is queued.

```json
{"status": "duplicate", "incident_ids": [], "duplicate_of": ["INC-20261029100000-a1b2c3"]}
```

**Response 401:** Missing or invalid bearer token / signature (when `WEBHOOK_SECRET` is set).

---

### `POST /webhook/datadog`

Receive Datadog monitor alerts. Datadog must send the custom payload shown in the
[setup steps](PLATFORM_SUPPORT.md#datadog-ingress).

**Headers:**

| Header | Required | Description |
|--------|----------|-------------|
| `Authorization` | Yes, or sign instead (unless `WEBHOOK_AUTH_DISABLED=true` with no secret) | `Bearer <WEBHOOK_SECRET>`, set in the Datadog webhook's custom headers |
| `X-Hub-Signature-256` or `X-Webhook-Signature` | Alternative to `Authorization` | HMAC SHA-256 of the raw body |
| `X-Org-ID` | With an org's own secret | Organization ID (custom header). Without it the platform secret and the agent's `ORG_ID` apply |

Only the `Triggered` and `Re-Triggered` transitions are queued, with `source: "datadog"`. Every tag that
has a value becomes a label. `kube_namespace`, `pod_name` and `service` tags also set `namespace`, `pod`
and `service`, and the `host` tag or else the hostname sets `node`. A value is used only when it is a
valid name.
`severity` is `critical` for P1 and P2, `info` for P4 and P5, and otherwise `warning`.

**Response 200:** `{"status": "queued", "incident_ids": ["..."]}`, or for any other transition
`{"status": "ignored", "transition": "Recovered"}`.

**Repeat notifications:** a delivery with the same `alert_id`, `alert_cycle_key` and `alert_scope` within
`ALERT_DEDUPE_WINDOW_SEC` returns `"status": "duplicate"`, as for Grafana.

**Response 400:** `alert_transition` or `alert_id` is missing: the custom payload is not set.

**Response 401:** Missing or invalid bearer token / signature (when `WEBHOOK_SECRET` is set).

---

### `POST /webhook/cloudwatch`

Receive CloudWatch alarms through an Amazon SNS HTTPS subscription
([setup steps](PLATFORM_SUPPORT.md#cloudwatch-ingress)).

**Query parameters and headers:**

| Name | Required | Description |
|------|----------|-------------|
| `token` (query) | Yes, or use a header instead (unless `WEBHOOK_AUTH_DISABLED=true` with no secret) | `WEBHOOK_SECRET`, or the org's own |
| `org_id` (query) | With an org's own secret | Organization ID, when `X-Org-ID` is absent. Without either, the platform secret and the agent's `ORG_ID` apply |
| `Authorization`, `X-Hub-Signature-256`, `X-Webhook-Signature`, `X-Org-ID` | No | The same as Grafana; SNS cannot send them |

After the token, the agent checks the SNS signature. The signing certificate must come from the SNS
endpoint of the topic's own region, and the message must be no more than about an hour old. Then:

| Message | Result |
|---|---|
| `SubscriptionConfirmation` | The agent confirms the subscription at that SNS endpoint and never requests `SubscribeURL`: `{"status": "confirmed", "topic_arn": "..."}` |
| Alarm in the `ALARM` state | Queued with `source: "cloudwatch"` and `type: "cloud_aws"` (`security` for security alerts) |
| Any other alarm state | `{"status": "ignored", "state": "OK"}` |
| Any other message, or `UnsubscribeConfirmation` | `{"status": "ignored", "reason": "..."}` |

The metric's dimensions become labels, and the ones that name a resource the AWS collector reads set
`resource_type` and `resource_id`. This covers EC2, Auto Scaling, Lambda, RDS, ElastiCache, DynamoDB, S3,
load balancers (classic and application), Elastic Beanstalk, EKS and log groups. The context also has
`region`, `account_id`, `alarm_arn` and, for a composite alarm, `alarm_rule`.

**Repeat notifications:** the same alarm with the same `StateChangeTime` within
`ALERT_DEDUPE_WINDOW_SEC` returns `"status": "duplicate"`, as for Grafana.

**Response 400:** Not an SNS message, for example because raw message delivery is on.

**Response 401:** Missing or invalid token (when `WEBHOOK_SECRET` is set), or `Invalid SNS signature`.

**Response 502 / 503:** SNS did not confirm the subscription (502), or the signing certificate could not
be fetched (503). SNS retries both.

---

### `POST /webhook/azure-monitor`

Receive Azure Monitor alerts from an action group webhook that uses the common alert schema
([setup steps](PLATFORM_SUPPORT.md#azure-monitor-ingress)).

**Query parameters and headers:** the same as `POST /webhook/cloudwatch`.

Alerts whose `monitorCondition` is `Fired` are queued with `source: "azure_monitor"` and
`type: "cloud_azure"` (`security` for security alerts). The first ID in `alertTargetIDs`, and then in
`configurationItems`, that the Azure collector can read sets `resource_type`, `resource_id` and
`params.resource_group`. All targets are in `alert_target_ids`. `severity` is `critical` for Sev0 and
Sev1, `warning` for Sev2 and `info` for Sev3 and Sev4.

**Response 200:** `{"status": "queued", "incident_ids": ["..."]}`, or for any other condition
`{"status": "ignored", "condition": "Resolved"}`.

**Repeat notifications:** a delivery with the same `alertId` within `ALERT_DEDUPE_WINDOW_SEC` returns
`"status": "duplicate"`, as for Grafana.

**Response 400:** The payload does not use the common alert schema.

**Response 401:** Missing or invalid token (when `WEBHOOK_SECRET` is set).

---

### `POST /webhook/alertmanager`

Receive Prometheus Alertmanager alerts.

**Headers:**

| Header | Required | Description |
|--------|----------|-------------|
| `Content-Type` | Yes | `application/json` |
| `Authorization` | Yes, or sign instead (unless `WEBHOOK_AUTH_DISABLED=true` with no secret) | `Bearer <WEBHOOK_SECRET>` — set via `http_config.authorization` in `alertmanager.yml` |
| `X-Hub-Signature-256` or `X-Webhook-Signature` | Alternative to `Authorization` | HMAC SHA-256 signature of the raw body (see [Webhook signatures](#webhook-signatures)) |
| `X-Org-ID` | No | Organization ID |

**Request body:** Standard Alertmanager webhook JSON. Only `firing` alerts are queued. An alert
annotation `logql` (or `loki_query`) sets the Loki query used to attach logs; see `POST /webhook/grafana`.

**Example:**

```bash
curl -X POST http://localhost:8000/webhook/alertmanager \
  -H "Content-Type: application/json" \
  -H "X-Org-ID: acme-corp" \
  -d '{
    "alerts": [{
      "status": "firing",
      "labels": {
        "alertname": "PodCrashLooping",
        "namespace": "production",
        "pod": "api-xyz"
      },
      "annotations": {
        "summary": "Pod is crash looping"
      }
    }]
  }'
```

**Response 200:**

```json
{
  "status": "queued",
  "incident_ids": ["INC-20260617120000-a1b2c3"]
}
```

**Response 401:** Missing or invalid webhook signature (when `WEBHOOK_SECRET` is set).

---

### `POST /webhook/github`

Receive GitHub Actions webhooks.

**Headers:**

| Header | Required | Description |
|--------|----------|-------------|
| `X-GitHub-Event` | Yes | Must be `workflow_run` |
| `X-Hub-Signature-256` | Yes (unless `WEBHOOK_AUTH_DISABLED=true` with no secret) | HMAC SHA-256 signature |
| `X-Org-ID` | No | Organization ID |

Only processes `workflow_run` events where `conclusion` is `failure`.

**Response 200 (queued):**

```json
{
  "status": "queued",
  "type": "cicd",
  "incident_id": "INC-20260617120000-a1b2c3"
}
```

**Response 200 (ignored):**

```json
{
  "status": "ignored",
  "event": "push"
}
```

**Response 401:** Invalid webhook signature.

---

### `POST /slack/command`

The slash command `/deagent stop [reason]` and `/deagent resume` switches the [emergency stop](#emergency-stop) of
one org. Create the command in your Slack app with the Request URL `https://<host>/slack/command?org_id=<org>`;
without `org_id` it is for `ORG_ID`. Requests are verified like those of `/slack/action`.

Only users listed in `SLACK_APPROVER_IDS` can use it. Without that list nobody can, because any member of the
workspace could type the command. The reply is visible only to them; the channel gets the announcement.

---

### `POST /slack/action`

Slack interactive button callback for approval workflow.

Approval buttons retain the organisation that requested the action. Execution
uses that organisation's credentials and restores the shared clients afterwards,
including when execution fails or is cancelled. Buttons created before this
organisation context was added must be requested again; callbacks without it
return HTTP 400 instead of selecting an organisation implicitly.

**Who can approve:** set `SLACK_APPROVER_IDS` to a comma-separated list of Slack user IDs (globally, or
per org with `PUT /orgs/{org_id}/config`; the org's value wins). A click from anyone else gets an
ephemeral "not an approver" reply and nothing runs. Without the setting, any channel member can approve
and a warning is logged. Every approval, rejection and refusal is stored as an
`approval-<timestamp>-<decision>.json` incident log with the Slack user ID and name and the command,
and the confirmation message names the approver.

**Commands that contain secrets:** the approval message shows the command with secrets redacted.
If redaction changed anything (a password, token, key or other secret-looking text), the message
has no Approve or Reject buttons and says why: an approver must be able to read everything a
button runs. Run such a command yourself after checking it, or have it rewritten without the secret.
An approval command containing a backtick, which the message shows as `｀` but a shell runs as
command substitution, and an approval command too long to show whole in one Slack text block (over
2,975 characters once `&`, `<` and `>` are escaped) get no buttons either, and the message says why.
The same goes for a command that is shown whole but too long for a button: Slack allows 2,000
characters in a button's value, which holds the organisation ID, the incident ID and the
base64-encoded command. With IDs of usual length that leaves about 1,440 bytes for the command.

**Rejection:** once a rejection has cancelled the approval, a later Approve click on that message runs
nothing, with one exception below. The approver who clicks is told who rejected the request and when
(stored as `denied`), or gets the expiry reply once it has expired. The first rejection's confirmation
says if an unexpired approval was already used or could not be cancelled. A new request for the same
command is not affected. If a cancelled request's rejection details can't be saved or read, a later
click can be answered as approved, but still runs nothing. A button that holds the command itself
(Kubernetes rollback, Helm, ArgoCD, some `notify_slack` requests) can be approved for 7 days after its
message was sent. A later Approve click runs nothing, gets a "too old to approve" reply and is stored as
`expired`. Only after those 7 days does the daily retention pass delete the decision kept for that
message, whatever `AUDIT_RETENTION_DAYS` is. In an outage, Approve on such a button runs nothing and
answers that the request is too old or could not be checked, or returns an HTTP error. After a restart
with in-memory storage, such a button works again until the 7 days end, even if it was rejected. None of
this protects a click on such a button that does not name its message: Approve then has no age limit,
and Reject cancels nothing.

**Expiry:** an approval button stays usable for `APPROVAL_TTL_SECONDS` (default 3600, bounded to
300–86400); containment requests use `CONTAINMENT_APPROVAL_TTL_SECONDS` when it is set. A click after
expiry gets an ephemeral "This approval expired at HH:MM UTC" reply, nothing runs, and the click is
stored with the decision `expired`. Changing either setting does not affect buttons already sent: each
reference carries its own expiry.

An approval message with buttons shows when it expires ("Expires at HH:MM UTC on YYYY-MM-DD (in 59m)").
If the approval is neither used nor cancelled by a rejection in time, the containment reminder loop
(`CONTAINMENT_REMINDER_INTERVAL_SEC`) posts one "This approval expired unanswered" message to the
channel with the request's summary. If Slack does not accept it, it is posted again after growing waits,
for a week after the expiry. An approval clicked 15 minutes or more after it was requested names
its age in the confirmation ("requested 3h 40m ago; check it is still needed").

**Content-Type:** `application/x-www-form-urlencoded`

**Headers:**

| Header | Required | Description |
|--------|----------|-------------|
| `X-Slack-Signature` | If `SLACK_SIGNING_SECRET` set | Slack `v0=` request signature |
| `X-Slack-Request-Timestamp` | If `SLACK_SIGNING_SECRET` set | Unix seconds; rejected if more than 5 minutes from the server clock |

**Replies:** each click carries a `response_url`. The server posts its reply there as JSON, in the
background, and answers the click with an empty HTTP 200. When the request is answered with an error,
such as HTTP 400 or 401, nothing is posted. Everyone in the channel sees the confirmation of an approval
or a rejection; only the person who clicked sees any other posted reply. The approval message stays in
the channel. The server needs outbound HTTPS to `hooks.slack.com` (`hooks.slack-gov.com` for GovSlack).
If the post fails, the server logs a warning and still runs the approved command or the escalation. The
server accepts only an HTTPS `response_url` on one of these two hosts, on port 443 and without a user
name or password. If the URL is missing or refused, the reply is returned in the HTTP response body.

**Form field:** `payload` — JSON string from Slack.

Normally configured in your Slack app as the Interactivity Request URL. Slack sends both
headers on interactive payloads; set `SLACK_SIGNING_SECRET` to the app's signing secret to
have them verified.

**Response 401:** Missing, stale, or invalid Slack signature (when `SLACK_SIGNING_SECRET` is set).
When the secret is unset, verification is skipped entirely.

---

## Incident types

| `type` value | Use case |
|--------------|----------|
| `k8s` | Pod crashes, OOM, ImagePullBackOff |
| `cicd` | Pipeline/build failures |
| `server` | CPU, memory, disk, nginx/systemd |
| `dockerfile` | Docker build failures |
| `argocd` | GitOps sync/health issues |
| `cloud_aws` | AWS resource issues |
| `cloud_gcp` | GCP resource issues |
| `cloud_azure` | Azure resource issues |

---

## Async processing model

```text
Webhook received
       │
       ▼
Enqueue to {org_id}/queue/pending/
       │
       ▼
Background worker claims incident
       │
       ▼
Agent runs (with checkpoint resume)
       │
       ├── Logs → {org_id}/logs/{year}/{month}/{incident_id}/
       ├── Audit → {org_id}/audit/{year}/{month}/{incident_id}.json
       └── Slack notification
```

**Queue worker settings** (`.env`):

```bash
QUEUE_POLL_INTERVAL_SEC=5
ORG_ID=acme-corp
ORG_IDS=acme-corp,beta-corp   # multi-tenant worker
```

---

## Storage configuration

```bash
STORAGE_PROVIDER=memory   # dev: memory | s3 | minio | gcs | azure
STORAGE_BUCKET=devops-agent
ORG_ID=acme-corp
AUDIT_RETENTION_DAYS=90
```

See `.env.example` for provider-specific settings — including the MinIO
(`STORAGE_ENDPOINT_URL`, `STORAGE_ACCESS_KEY`, `STORAGE_SECRET_KEY`) and Azure
(`AZURE_STORAGE_CONNECTION_STRING`, `AZURE_STORAGE_ACCOUNT_URL`) credentials.
It lists every variable the server reads, and
`tests/test_env_example_coverage.py` keeps it that way.

---

## Related docs

- [API Testing Guide](API_TESTING.md) — Postman and curl test procedures
- [Postman collection](../postman/DevOps-AI-Agent.postman_collection.json)
- [Getting Started](GETTING_STARTED.md)
