# Postman Collection

Import these files into [Postman](https://www.postman.com/) to test the DevOps AI Agent API.

## Files

| File | Purpose |
|------|---------|
| `DevOps-AI-Agent.postman_collection.json` | All API endpoints with test scripts |
| `DevOps-AI-Agent-Local.postman_environment.json` | Local dev variables (`baseUrl`, `orgId`) |

## Quick start

1. Start the agent: `uvicorn api.server:app --reload --port 8000`
2. Postman → **Import** → select both JSON files
3. Select environment **DevOps AI Agent — Local** (top-right)
4. Set `webhookSecret` to the agent's `WEBHOOK_SECRET`
5. Run **End-to-End Test Flow** folder in order

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `baseUrl` | `http://localhost:8000` | Agent base URL |
| `orgId` | `acme-corp` | Organization ID for scoped storage |
| `webhookSecret` | `change-me-to-random-string` | Signs `/webhook/*` requests; must match `WEBHOOK_SECRET` on the agent |
| `docPath` | `runbooks/k8s-oom.md` | Path for file upload tests |
| `incidentId` | *(auto)* | Set by webhook test scripts |

Every `/webhook/*` request is signed, with a timestamp, by a collection-level pre-request script. With an empty
`webhookSecret` the requests are sent unsigned, which only an agent with no `WEBHOOK_SECRET` and
`WEBHOOK_AUTH_DISABLED=true` accepts (local development only).

Sending the Alertmanager request again within `ALERT_DEDUPE_WINDOW_SEC` (one hour by default) returns
`duplicate`, because it is the same alert.

The Slack requests are not signed. They need an agent with no `SLACK_SIGNING_SECRET` and
`SLACK_AUTH_DISABLED=true` (local development only).

## Collection structure

```
DevOps AI Agent API
├── Health & Audit
│   ├── Health Check
│   └── Get Audit Log
├── Organization Documentation
│   ├── Upload Doc (JSON)
│   ├── Upload Doc (File)
│   ├── List Docs
│   ├── Get Doc
│   └── Delete Doc
├── Webhooks
│   ├── Manual Trigger — K8s / CI/CD / Server / ArgoCD
│   ├── Alertmanager Webhook
│   └── GitHub Actions Webhook
├── Slack Integration
│   ├── Approve / Reject
└── End-to-End Test Flow
    ├── 1. Health Check
    ├── 2. Upload Runbook
    ├── 3. Trigger K8s Incident
    └── 4. Poll Audit
```

## Documentation

- [API Reference](../docs/API_REFERENCE.md)
- [API Testing Guide](../docs/API_TESTING.md)

## Production environment

Duplicate the environment and update:

```
baseUrl = https://agent.yourcompany.com
orgId   = your-production-org
webhookSecret = the agent's WEBHOOK_SECRET
```
