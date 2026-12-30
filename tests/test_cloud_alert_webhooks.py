"""Datadog, CloudWatch (SNS) and Azure Monitor alert webhooks."""
import copy
import hashlib
import hmac
import json
import logging
import os
import time
from unittest.mock import AsyncMock

os.environ.setdefault("ANTHROPIC_API_KEY", "dummy-test-key")

import httpx
import pytest
from fastapi.testclient import TestClient

from tests.test_sns_verification import CERT_URL, CONFIRM_URL, TOPIC_ARN, aws, confirmation, notification, sign

PLATFORM = "platform-secret"
ACME = "acme-secret"

# https://docs.datadoghq.com/integrations/webhooks/ (the example values of each variable)
DATADOG = {
    "alert_id": "1234",
    "alert_transition": "Triggered",
    "alert_cycle_key": "8412903771",
    "alert_priority": "P1",
    "alert_scope": "availability-zone:us-east-1a, role:computing-node",
    "event_title": "[Triggered] [Memory Alert]",
    "event_msg": "Memory is above 90%",
    "hostname": "ip-012345",
    "tags": "monitor, name:myService, role:computing-node, env:prod, service:checkout, "
    "kube_namespace:shop, pod_name:checkout-7d9f, url:http://a:80, role:second, empty:",
    "link": "https://app.datadoghq.com/event/jump_to?event_id=123456",
    "date": "1406662672000",
}

# Schema: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Notify_Users_Alarm_Changes.html
# Values: https://cran.r-project.org/web/packages/lambdr/vignettes/eventbridge-and-sns-invocations.html
ALARM = {
    "AlarmName": "test-lambda-parity",
    "AlarmDescription": None,
    "AWSAccountId": "123456789012",
    "NewStateValue": "ALARM",
    "NewStateReason": "Threshold Crossed: 1 datapoint was greater than the threshold (0.0).",
    "StateChangeTime": "2021-10-21T10:20:50.932+0000",
    "Region": "Asia Pacific (Sydney)",
    "AlarmArn": "arn:aws:cloudwatch:ap-southeast-2:123456789012:alarm:test-lambda-parity",
    "OldStateValue": "OK",
    "Trigger": {
        "MetricName": "NumberOfObjects",
        "Namespace": "AWS/S3",
        "StatisticType": "Statistic",
        "Statistic": "MAXIMUM",
        "Unit": None,
        "Dimensions": [
            {"value": "random-data", "name": "BucketName"},
            {"value": "AllStorageTypes", "name": "StorageType"},
        ],
        "Period": 60,
        "EvaluationPeriods": 1,
        "ComparisonOperator": "GreaterThanOrEqualToThreshold",
        "Threshold": 0.0,
    },
}

# https://github.com/aws/aws-lambda-go/blob/main/events/testdata/cloudwatch-alarm-sns-payload-multiple-metrics.json
METRIC_MATH_TRIGGER = {
    "Period": 60,
    "EvaluationPeriods": 1,
    "ComparisonOperator": "GreaterThanThreshold",
    "Threshold": 0.0,
    "Metrics": [
        {"Expression": "m1*1", "Id": "e1", "Label": "Expression1", "ReturnData": True},
        {
            "Id": "m1",
            "MetricStat": {
                "Metric": {
                    "Dimensions": [{"value": "TestInstance", "name": "InstanceId"}],
                    "MetricName": "NetworkOut",
                    "Namespace": "AWS/EC2",
                },
                "Period": 60,
                "Stat": "Average",
            },
            "ReturnData": False,
        },
    ],
}

# https://learn.microsoft.com/en-us/azure/azure-monitor/alerts/alerts-payload-samples
# ("Metric alert - Static threshold" test action)
SUBSCRIPTION = "/subscriptions/aaaa0a0a-bb1b-cc2c-dd3d-eeeeee4e4e4e"
STORAGE_ID = f"{SUBSCRIPTION}/resourcegroups/test-RG/providers/microsoft.storage/storageaccounts/test-storageAccount"
WORKSPACE_ID = (
    f"{SUBSCRIPTION}/resourcegroups/test-RG/providers/microsoft.operationalinsights/workspaces/test-logAnalyticsWorkspace"
)
AZURE = {
    "schemaId": "azureMonitorCommonAlertSchema",
    "data": {
        "essentials": {
            "alertId": f"{SUBSCRIPTION}/providers/Microsoft.AlertsManagement/alerts/eeeeeeee-4444-5555-6666-ffffffffffff",
            "alertRule": "test-metricAlertRule",
            "severity": "Sev4",
            "signalType": "Metric",
            "monitorCondition": "Fired",
            "monitoringService": "Platform",
            "alertTargetIDs": [STORAGE_ID],
            "configurationItems": ["test-storageAccount"],
            "originAlertId": "1234567890",
            "firedDateTime": "2025-04-15T18:17:12.851Z",
            "description": "Alertruledescription",
            "essentialsVersion": "1.0",
            "alertContextVersion": "1.0",
        },
        "alertContext": {
            "properties": {"customKey1": "value1"},
            "conditionType": "SingleResourceMultipleMetricCriteria",
            "condition": {
                "windowSize": "PT5M",
                "allOf": [{"metricName": "Transactions", "operator": "GreaterThan", "threshold": "0"}],
            },
        },
        "customProperties": {"customKey1": "value1"},
    },
}


def alarm(**fields):
    return {**copy.deepcopy(ALARM), **fields}


def trigger(namespace, **dimensions):
    return {
        "Namespace": namespace,
        "Dimensions": [{"name": name, "value": value} for name, value in dimensions.items()],
    }


def azure(**essentials):
    payload = copy.deepcopy(AZURE)
    payload["data"]["essentials"].update(essentials)
    return payload


def sns(message, **fields):
    """A signed SNS notification carrying ``message``."""
    text = message if isinstance(message, str) else json.dumps(message)
    return sign(notification(Message=text, **{"Subject": None, **fields}))


PAYLOADS = {
    "datadog": lambda: dict(DATADOG),
    "cloudwatch": lambda: sns(ALARM),
    "azure-monitor": lambda: copy.deepcopy(AZURE),
}
EVERY_SOURCE = pytest.mark.parametrize("source", PAYLOADS)
QUERY_TOKEN_SOURCES = pytest.mark.parametrize("source", ["cloudwatch", "azure-monitor"])


@pytest.fixture
def app(monkeypatch, aws):
    from api import server
    from services.alert_dedupe import AlertDeduper
    from services.org_config import OrgConfig
    from storage.memory_storage import MemoryStorage

    storage = MemoryStorage()
    config = OrgConfig(storage=storage)
    config.save("acme", {"WEBHOOK_SECRET": ACME})
    monkeypatch.setattr(server, "org_config", config)
    monkeypatch.setattr(server, "alert_deduper", AlertDeduper(storage=storage))
    monkeypatch.setenv("WEBHOOK_SECRET", PLATFORM)
    monkeypatch.setenv("ORG_ID", "default")
    for name in (
        "WEBHOOK_AUTH_DISABLED", "REQUIRE_ORG_WEBHOOK_SECRET", "ALERT_DEDUPE_WINDOW_SEC", "ALLOWED_IPS",
    ):
        monkeypatch.delenv(name, raising=False)
    enqueue = AsyncMock(side_effect=lambda ctx, **kw: kw.get("incident_id") or "INC-1")
    monkeypatch.setattr(server, "enqueue_incident", enqueue)
    server.enqueued = enqueue
    return server


def post(app, source, payload, headers=None, params=None):
    if headers is None and params is None:
        headers = {"Authorization": f"Bearer {PLATFORM}"}
    client = TestClient(app.app, raise_server_exceptions=False)
    body = payload if isinstance(payload, str) else json.dumps(payload)
    return client.post(f"/webhook/{source}", content=body, headers=headers, params=params)


def queued(app, source, payload):
    """The context queued for one delivery."""
    response = post(app, source, payload)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "queued", response.text
    return app.enqueued.call_args.args[0]


# ─── Authentication ───────────────────────────────────────────────────────────


@EVERY_SOURCE
def test_an_org_secret_queues_for_that_org(app, source):
    response = post(app, source, PAYLOADS[source](), {"Authorization": f"Bearer {ACME}", "X-Org-ID": "acme"})
    assert response.status_code == 200 and response.json()["status"] == "queued"
    assert app.enqueued.call_args.args[0]["org_id"] == "acme"


@EVERY_SOURCE
@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer wrong"},
        {"X-Org-ID": "acme"},
        {"X-Org-ID": "acme", "Authorization": f"Bearer {PLATFORM}"},
        {"Authorization": f"Bearer {ACME}"},
    ],
    ids=["no-token", "wrong-token", "org-without-token", "platform-secret-for-acme", "acme-secret-without-org"],
)
def test_other_credentials_are_refused_before_any_request(app, aws, source, headers):
    assert post(app, source, PAYLOADS[source](), headers).status_code == 401
    app.enqueued.assert_not_called()
    assert aws.requests == []


@EVERY_SOURCE
def test_no_configured_secret_is_503(app, aws, monkeypatch, source):
    monkeypatch.delenv("WEBHOOK_SECRET")
    assert post(app, source, PAYLOADS[source]()).status_code == 503
    assert aws.requests == []


@EVERY_SOURCE
def test_the_agents_own_org_must_be_named_with_its_own_secret(app, source):
    app.org_config.save("default", {"WEBHOOK_SECRET": "own-secret"})
    if source == "datadog":
        unnamed = {"headers": {"Authorization": "Bearer own-secret"}}
        named = {"headers": {"Authorization": "Bearer own-secret", "X-Org-ID": "default"}}
    else:
        unnamed = {"params": {"token": "own-secret"}}
        named = {"params": {"token": "own-secret", "org_id": "default"}}
    assert post(app, source, PAYLOADS[source](), **unnamed).status_code == 401
    response = post(app, source, PAYLOADS[source](), **named)
    assert response.status_code == 200 and response.json()["status"] == "queued"


@EVERY_SOURCE
@pytest.mark.parametrize("timestamped", [False, True])
def test_an_hmac_signature_authenticates(app, source, timestamped):
    body = json.dumps(PAYLOADS[source]())
    now = str(int(time.time()))
    signed = f"{now}.{body}" if timestamped else body
    signature = "sha256=" + hmac.new(PLATFORM.encode(), signed.encode(), hashlib.sha256).hexdigest()
    headers = {"X-Hub-Signature-256": signature}
    if timestamped:
        headers = {"X-Webhook-Signature": signature, "X-Webhook-Timestamp": now}
    response = post(app, source, body, headers)
    assert response.status_code == 200 and response.json()["status"] == "queued"


def test_no_subscription_is_confirmed_for_an_org_that_needs_its_own_secret(app, aws, monkeypatch):
    monkeypatch.setenv("REQUIRE_ORG_WEBHOOK_SECRET", "true")
    params = {"token": PLATFORM, "org_id": "other"}
    assert post(app, "cloudwatch", sign(confirmation()), params=params).status_code == 403
    assert aws.requests == []


@EVERY_SOURCE
def test_an_org_named_in_the_payload_is_ignored(app, source):
    payload = {**PAYLOADS[source](), "org_id": "acme"}
    assert queued(app, source, payload)["org_id"] == "default"


@QUERY_TOKEN_SOURCES
def test_a_query_token_authenticates(app, source):
    response = post(app, source, PAYLOADS[source](), params={"token": ACME, "org_id": "acme"})
    assert response.status_code == 200 and response.json()["status"] == "queued"
    assert app.enqueued.call_args.args[0]["org_id"] == "acme"


@QUERY_TOKEN_SOURCES
@pytest.mark.parametrize(
    "params, headers",
    [
        ({"token": "wrong"}, {}),
        ({"token": "wrong"}, {"Authorization": f"Bearer {PLATFORM}"}),
        ({"token": PLATFORM, "org_id": "acme"}, {}),
        ({"token": ACME}, {}),
        ({"token": ACME, "org_id": "acme"}, {"X-Org-ID": "other"}),
    ],
    ids=["wrong", "wrong-with-good-header", "platform-secret-for-acme", "acme-secret-without-org", "header-org-wins"],
)
def test_a_wrong_query_token_is_refused_before_any_request(app, aws, source, params, headers):
    assert post(app, source, PAYLOADS[source](), headers, params).status_code == 401
    app.enqueued.assert_not_called()
    assert aws.requests == []


@QUERY_TOKEN_SOURCES
def test_the_query_token_wins_over_the_authorization_header(app, source):
    response = post(app, source, PAYLOADS[source](), {"Authorization": "Bearer entra-jwt"}, {"token": PLATFORM})
    assert response.status_code == 200 and response.json()["status"] == "queued"


def test_datadog_has_no_query_token(app):
    assert post(app, "datadog", DATADOG, params={"token": PLATFORM}).status_code == 401


@pytest.mark.parametrize(
    "path, shown",
    [
        ("/webhook/cloudwatch?token=s3cret&org_id=acme", "/webhook/cloudwatch?token=***&org_id=acme"),
        ("/webhook/azure-monitor?org_id=a&token=s3cret", "/webhook/azure-monitor?org_id=a&token=***"),
        ("/webhook/azure-monitor?%74oken=s3cret&token=s3cret", "/webhook/azure-monitor?%74oken=***&token=***"),
        # Not accepted as auth, but a misconfigured sender's secret still stays out of the log.
        ("/webhook/cloudwatch?TOKEN=s3cret", "/webhook/cloudwatch?TOKEN=***"),
        ("/webhook/cloudwatch?Token=s3cret&org_id=acme", "/webhook/cloudwatch?Token=***&org_id=acme"),
        ("/webhook/azure-monitor?+token=s3cret", "/webhook/azure-monitor?+token=***"),
        ("/webhook/azure-monitor?tokens=kept", "/webhook/azure-monitor?tokens=kept"),
        ("/audit?tokens=5&x=token", "/audit?tokens=5&x=token"),
        ("/health", "/health"),
    ],
)
def test_the_access_log_hides_query_tokens(app, caplog, path, shown):
    logger = logging.getLogger("uvicorn.access")
    with caplog.at_level(logging.INFO, logger="uvicorn.access"):
        # the call uvicorn's HTTP protocols make
        logger.info('%s - "%s %s HTTP/%s" %d', "192.0.2.1:5000", "POST", path, "1.1", 200)
    assert caplog.messages == [f'192.0.2.1:5000 - "POST {shown} HTTP/1.1" 200']


def test_other_access_log_records_are_unchanged(app, caplog):
    logger = logging.getLogger("uvicorn.access")
    with caplog.at_level(logging.INFO, logger="uvicorn.access"):
        logger.info("plain")
        logger.info("%s", "?token=x")
        logger.info("%(a)s", {"a": "?token=x"})
        logger.info("%s %s %s", "a", "b", 3)
    assert caplog.messages == ["plain", "?token=x", "?token=x", "a b 3"]


# ─── Repeats ──────────────────────────────────────────────────────────────────


REPEATS = [
    ("datadog", DATADOG, {**DATADOG, "alert_transition": "Re-Triggered", "event_title": "[Re-Triggered] [Memory Alert]"}),
    ("cloudwatch", ALARM, ALARM),
    ("azure-monitor", AZURE, AZURE),
    ("azure-monitor", azure(alertId=None), azure(alertId=None)),
]
NEW_FIRINGS = [
    ("datadog", DATADOG, {**DATADOG, "alert_cycle_key": "8412903772"}),
    ("datadog", DATADOG, {**DATADOG, "alert_scope": "availability-zone:us-east-1b"}),
    ("datadog", {**DATADOG, "alert_scope": ""}, {**DATADOG, "alert_scope": "", "tags": "host:b"}),
    ("cloudwatch", ALARM, alarm(StateChangeTime="2021-10-21T11:20:50.932+0000")),
    ("cloudwatch", alarm(AlarmContributorId="6d442278dba546f6"), alarm(AlarmContributorId="7d442278dba546f6")),
    ("azure-monitor", AZURE, azure(alertId=f"{SUBSCRIPTION}/providers/Microsoft.AlertsManagement/alerts/other")),
    ("azure-monitor", azure(alertId=None), azure(alertId=None, firedDateTime="2025-04-15T19:17:12.851Z")),
]


def deliver(app, source, payload):
    response = post(app, source, sns(payload) if source == "cloudwatch" else payload)
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize("source, first, second", REPEATS)
def test_a_repeat_is_a_duplicate(app, source, first, second):
    original = deliver(app, source, first)
    assert original["status"] == "queued"
    assert deliver(app, source, second) == {
        "status": "duplicate", "incident_ids": [], "duplicate_of": original["incident_ids"],
    }


@pytest.mark.parametrize("source, first, second", NEW_FIRINGS)
def test_a_new_firing_is_queued(app, source, first, second):
    assert deliver(app, source, first)["status"] == "queued"
    assert deliver(app, source, second)["status"] == "queued"
    assert app.enqueued.call_count == 2


# ─── Malformed payloads ───────────────────────────────────────────────────────


WRONG_TYPES = pytest.mark.parametrize("value", [None, 7, ["x"], {"x": 1}], ids=repr)


@WRONG_TYPES
@pytest.mark.parametrize("field", DATADOG)
def test_a_malformed_datadog_field_is_never_a_500(app, field, value):
    assert post(app, "datadog", {**DATADOG, field: value}).status_code in (200, 400)


@WRONG_TYPES
@pytest.mark.parametrize(
    "field",
    [
        "AlarmName", "AlarmDescription", "AWSAccountId", "NewStateValue", "NewStateReason",
        "StateChangeTime", "AlarmArn", "Trigger", "AlarmContributorId", "AlarmContributorAttributes",
        "AlarmRule",
    ],
)
def test_a_malformed_cloudwatch_field_is_never_a_500(app, field, value):
    assert post(app, "cloudwatch", sns({**ALARM, field: value})).status_code == 200


@WRONG_TYPES
@pytest.mark.parametrize(
    "shape",
    [
        lambda v: {"Namespace": v, "Dimensions": v},
        lambda v: {"Namespace": "AWS/EC2", "Dimensions": [v]},
        lambda v: {"Namespace": "AWS/EC2", "Dimensions": [{"name": v, "value": "a"}, {"name": "b", "value": v}]},
        lambda v: {"Metrics": v},
        lambda v: {"Metrics": [v]},
        lambda v: {"Metrics": [{"MetricStat": v}]},
        lambda v: {"Metrics": [{"MetricStat": {"Metric": v}}]},
    ],
)
def test_a_malformed_cloudwatch_trigger_is_never_a_500(app, shape, value):
    assert post(app, "cloudwatch", sns(alarm(Trigger=shape(value)))).status_code == 200


@WRONG_TYPES
@pytest.mark.parametrize(
    "field",
    [
        "alertId", "alertRule", "severity", "signalType", "monitorCondition", "monitoringService",
        "alertTargetIDs", "configurationItems", "firedDateTime", "description",
    ],
)
def test_a_malformed_azure_field_is_never_a_500(app, field, value):
    assert post(app, "azure-monitor", azure(**{field: value})).status_code == 200


@WRONG_TYPES
def test_malformed_azure_objects_are_never_a_500(app, value):
    assert post(app, "azure-monitor", {**AZURE, "schemaId": value}).status_code == 400
    assert post(app, "azure-monitor", {**AZURE, "data": value}).status_code == 400
    for context in (value, {"condition": value}):
        data = {**AZURE["data"], "alertContext": context}
        assert post(app, "azure-monitor", {**AZURE, "data": data}).status_code == 200


@pytest.mark.parametrize("value", [1e400, "\ud800"], ids=["infinity", "lone-surrogate"])
@pytest.mark.parametrize(
    "source, payload",
    [
        ("datadog", lambda value: {**DATADOG, "alert_transition": value}),
        ("cloudwatch", lambda value: sns(alarm(NewStateValue=value))),
        ("azure-monitor", lambda value: azure(monitorCondition=value)),
    ],
    ids=PAYLOADS,
)
def test_an_ignored_state_that_json_cannot_encode_is_not_a_500(app, source, payload, value):
    response = post(app, source, payload(value))
    assert response.status_code == 200 and response.json()["status"] == "ignored"


@EVERY_SOURCE
@pytest.mark.parametrize("body", ["", "not json", "[]", "null", '"text"'])
def test_a_body_that_is_not_an_object_is_400(app, source, body):
    assert post(app, source, body).status_code == 400


# ─── Datadog ──────────────────────────────────────────────────────────────────


def test_datadog_alert_is_mapped(app):
    context = queued(app, "datadog", DATADOG)
    labels = {
        "alertname": "[Triggered] [Memory Alert]",
        "name": "myService",
        "role": "computing-node",
        "env": "prod",
        "service": "checkout",
        "kube_namespace": "shop",
        "namespace": "shop",
        "pod_name": "checkout-7d9f",
        "pod": "checkout-7d9f",
        "url": "http://a:80",
    }
    assert context == {
        "type": "server",
        "source": "datadog",
        "org_id": "default",
        "alertname": "[Triggered] [Memory Alert]",
        "severity": "critical",
        "namespace": "shop",
        "pod": "checkout-7d9f",
        "service": "checkout",
        "node": "ip-012345",
        "summary": "[Triggered] [Memory Alert]",
        "description": "Memory is above 90%",
        "html_url": "https://app.datadoghq.com/event/jump_to?event_id=123456",
        "starts_at": "2014-07-29T19:37:52+00:00",
        "labels": labels,
    }


@pytest.mark.parametrize("transition", ["Triggered", "Re-Triggered", " Triggered "])
def test_datadog_firing_transitions_are_queued(app, transition):
    queued(app, "datadog", {**DATADOG, "alert_transition": transition})


@pytest.mark.parametrize(
    "transition", ["Recovered", "No Data", "Re-No Data", "Warn", "Re-Warn", "Renotify", "triggered", ""]
)
def test_other_datadog_transitions_are_ignored(app, transition):
    response = post(app, "datadog", {**DATADOG, "alert_transition": transition})
    assert response.status_code == 200
    assert response.json() == {"status": "ignored", "transition": transition}
    app.enqueued.assert_not_called()


def test_datadog_default_payload_is_400_and_names_the_custom_payload(app):
    # https://www.pulumi.com/docs/ai/agents/triggers/datadog/ (keys of the default payload)
    response = post(app, "datadog", {"id": "1234567", "title": "[Triggered] [Memory Alert]", "body": "text"})
    assert response.status_code == 400
    assert "custom payload" in response.json()["detail"]


@pytest.mark.parametrize("alert_id", ["", None])
def test_datadog_alert_without_an_id_is_400(app, alert_id):
    response = post(app, "datadog", {**DATADOG, "alert_id": alert_id})
    assert response.status_code == 400 and "alert_id" in response.json()["detail"]


@pytest.mark.parametrize(
    "priority, severity",
    [("P1", "critical"), ("P2", "critical"), ("P3", "warning"), ("P4", "info"), ("P5", "info"), ("", "warning")],
)
def test_datadog_priority_sets_the_severity(app, priority, severity):
    assert queued(app, "datadog", {**DATADOG, "alert_priority": priority})["severity"] == severity


def test_datadog_host_tag_beats_the_hostname(app):
    context = queued(app, "datadog", {**DATADOG, "tags": "host:web-1"})
    assert context["node"] == "web-1" and "host" not in context


@pytest.mark.parametrize(
    "tags, hostname, node",
    [
        ("host:web-1", "", "web-1"),
        ("", "ip-10-0-0-1.ec2.internal", "ip-10-0-0-1.ec2.internal"),
        ("host:-x", "", None),
        ("host:a b", "", None),
        ("", "-x", None),
        ("", "a b", None),
        ("host:-x", "web-1", "web-1"),
        ("host:a b", "web-1", "web-1"),
    ],
)
def test_datadog_uses_the_host_only_when_it_is_a_host_name(app, tags, hostname, node):
    context = queued(app, "datadog", {**DATADOG, "tags": tags, "hostname": hostname})
    assert context["node"] == node
    assert context["labels"].get("host", "") == tags.removeprefix("host:")


@pytest.mark.parametrize(
    "tag, field, value, used",
    [
        ("kube_namespace", "namespace", "shop-prod", True),
        ("kube_namespace", "namespace", "-x", False),
        ("kube_namespace", "namespace", "a b", False),
        ("pod_name", "pod", "api-6d4cf56db6-x7k2p", True),
        ("pod_name", "pod", "-x", False),
        ("pod_name", "pod", "a b", False),
        ("service", "service", "checkout-api", True),
        ("service", "service", "getty@tty1", True),
        ("service", "service", "-x", False),
        ("service", "service", "a b", False),
    ],
)
def test_datadog_uses_a_tag_value_only_when_it_is_a_name(app, tag, field, value, used):
    context = queued(app, "datadog", {**DATADOG, "tags": f"{tag}:{value}"})
    assert context[field] == (value if used else None)
    assert context["labels"][tag] == context["labels"][field] == value


# ─── CloudWatch ───────────────────────────────────────────────────────────────


def test_cloudwatch_metric_alarm_is_mapped(app, aws):
    context = queued(app, "cloudwatch", sns(ALARM, Subject='ALARM: "test-lambda-parity" in Asia Pacific (Sydney)'))
    assert context == {
        "type": "cloud_aws",
        "source": "cloudwatch",
        "org_id": "default",
        "alertname": "test-lambda-parity",
        "severity": "warning",
        "summary": 'ALARM: "test-lambda-parity" in Asia Pacific (Sydney)',
        "description": "Threshold Crossed: 1 datapoint was greater than the threshold (0.0).",
        "starts_at": "2021-10-21T10:20:50.932+0000",
        "region": "ap-southeast-2",
        "account_id": "123456789012",
        "alarm_arn": "arn:aws:cloudwatch:ap-southeast-2:123456789012:alarm:test-lambda-parity",
        "resource_type": "s3",
        "resource_id": "random-data",
        "labels": {
            "alertname": "test-lambda-parity",
            "cloud_provider": "aws",
            "BucketName": "random-data",
            "StorageType": "AllStorageTypes",
        },
    }
    assert aws.urls() == [CERT_URL]


def test_cloudwatch_metric_math_alarm_uses_its_metrics(app):
    context = queued(app, "cloudwatch", sns(alarm(Trigger=METRIC_MATH_TRIGGER, AlarmDescription="Look here")))
    assert (context["resource_type"], context["resource_id"]) == ("ec2", "TestInstance")
    assert context["labels"]["InstanceId"] == "TestInstance"
    assert context["summary"] == "test-lambda-parity"
    assert context["description"] == f"Look here\n{ALARM['NewStateReason']}"


def test_cloudwatch_composite_alarm_has_its_rule_and_no_resource(app):
    # https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Notify_Users_Alarm_Changes.html
    composite = alarm(AlarmRule="ALARM(cpu) AND ALARM(errors)", TriggeringChildren=[{"Arn": "arn:aws:cloudwatch"}])
    del composite["Trigger"]
    context = queued(app, "cloudwatch", sns(composite))
    assert context["type"] == "cloud_aws"
    assert context["alarm_rule"] == "ALARM(cpu) AND ALARM(errors)"
    assert "resource_type" not in context and "resource_id" not in context


def test_cloudwatch_contributor_attributes_are_labels(app):
    # https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-actions.html
    contributor = alarm(AlarmContributorAttributes={"TableName": "example-dynamodb-table-name"})
    assert queued(app, "cloudwatch", sns(contributor))["labels"]["TableName"] == "example-dynamodb-table-name"


ALB = "arn:aws:elasticloadbalancing:ap-southeast-2:123456789012:loadbalancer/app/web/50dc6c495c0c9188"


@pytest.mark.parametrize(
    "metric, resource",
    [
        (trigger("AWS/EC2", InstanceId="i-0abc"), ("ec2", "i-0abc")),
        (trigger("AWS/EC2", AutoScalingGroupName="asg"), ("autoscaling", "asg")),
        (trigger("AWS/EC2", AutoScalingGroupName="asg", InstanceId="i-0abc"), ("ec2", "i-0abc")),
        (trigger("AWS/AutoScaling", AutoScalingGroupName="asg"), ("autoscaling", "asg")),
        (trigger("AWS/Lambda", FunctionName="fn"), ("lambda", "fn")),
        (trigger("AWS/RDS", DBInstanceIdentifier="db"), ("rds", "db")),
        (trigger("AWS/ElastiCache", CacheClusterId="c-001"), ("elasticache", "c-001")),
        (trigger("AWS/DynamoDB", TableName="t"), ("dynamodb", "t")),
        (trigger("AWS/ELB", LoadBalancerName="classic"), ("elb", "classic")),
        (trigger("AWS/ElasticBeanstalk", EnvironmentName="env"), ("elasticbeanstalk", "env")),
        (trigger("ContainerInsights", ClusterName="k", Namespace="shop"), ("eks", "k")),
        (trigger("AWS/EKS", ClusterName="k"), ("eks", "k")),
        (trigger("AWS/Logs", LogGroupName="/app"), ("cloudwatch", "/app")),
        (trigger("AWS/ApplicationELB", LoadBalancer="app/web/50dc6c495c0c9188"), ("alb", ALB)),
        (trigger("AWS/ECS", ClusterName="c", ServiceName="s"), None),
        (trigger("AWS/SQS", QueueName="q"), None),
        (trigger("Custom", InstanceId="i-0abc"), None),
    ],
)
def test_cloudwatch_dimensions_name_the_resource(app, metric, resource):
    context = queued(app, "cloudwatch", sns(alarm(Trigger=metric)))
    found = (context["resource_type"], context["resource_id"]) if "resource_type" in context else None
    assert found == resource


@pytest.mark.parametrize("arn", [None, "not-an-arn", "arn:aws:cloudwatch:::alarm:x"])
def test_an_alb_alarm_without_a_usable_arn_has_no_resource(app, arn):
    metric = trigger("AWS/ApplicationELB", LoadBalancer="app/web/50dc6c495c0c9188")
    context = queued(app, "cloudwatch", sns(alarm(Trigger=metric, AlarmArn=arn)))
    assert "resource_type" not in context and "resource_id" not in context


def test_the_first_cloudwatch_metric_with_a_resource_wins(app):
    metrics = [
        {"MetricStat": {"Metric": trigger("AWS/SQS", QueueName="q")}},
        {"MetricStat": {"Metric": trigger("AWS/Lambda", FunctionName="fn")}},
        {"MetricStat": {"Metric": trigger("AWS/EC2", InstanceId="i-0abc")}},
    ]
    context = queued(app, "cloudwatch", sns(alarm(Trigger={"Metrics": metrics})))
    assert (context["resource_type"], context["resource_id"]) == ("lambda", "fn")


@pytest.mark.parametrize("state", ["OK", "INSUFFICIENT_DATA"])
def test_other_cloudwatch_states_are_ignored(app, state):
    response = post(app, "cloudwatch", sns(alarm(NewStateValue=state)))
    assert response.json() == {"status": "ignored", "state": state}
    app.enqueued.assert_not_called()


@pytest.mark.parametrize("text", ["Hello world!", "[1]", "null", '{"detail": 1}', "[" * 100000])
def test_other_sns_notifications_are_ignored(app, text):
    response = post(app, "cloudwatch", sns(text))
    assert response.status_code == 200
    assert response.json() == {"status": "ignored", "reason": "not_a_cloudwatch_alarm"}


def test_raw_message_delivery_is_400_and_names_the_setting(app, aws):
    response = post(app, "cloudwatch", ALARM)
    assert response.status_code == 400 and "raw message delivery" in response.json()["detail"]
    assert aws.requests == []


def test_a_verified_subscription_is_confirmed_at_our_own_url(app, aws):
    message = sign(confirmation(SubscribeURL="https://example.net/steal"))
    response = post(app, "cloudwatch", message)
    assert response.status_code == 200
    assert response.json() == {"status": "confirmed", "topic_arn": TOPIC_ARN}
    certificate_request, confirm_request = aws.urls()
    assert certificate_request == CERT_URL
    assert confirm_request.startswith(f"{CONFIRM_URL}?Action=ConfirmSubscription&")
    app.enqueued.assert_not_called()


def test_a_forged_message_is_401_and_nothing_is_confirmed(app, aws, capsys):
    forged = {**sign(confirmation()), "Token": "forged-confirmation-token"}
    response = post(app, "cloudwatch", forged)
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid SNS signature"
    assert aws.urls() == [CERT_URL]
    logged = capsys.readouterr().out
    assert "signature does not match" in logged
    assert "forged-confirmation-token" not in logged and PLATFORM not in logged


def test_an_unreachable_certificate_is_503(app, aws):
    aws.pem = lambda request: httpx.Response(500)
    assert post(app, "cloudwatch", sns(ALARM)).status_code == 503
    app.enqueued.assert_not_called()


def test_a_failed_confirmation_is_502(app, aws):
    aws.confirm = lambda request: httpx.Response(500)
    assert post(app, "cloudwatch", sign(confirmation())).status_code == 502


def test_an_unsubscribe_confirmation_never_resubscribes(app, aws):
    response = post(app, "cloudwatch", sign(confirmation("UnsubscribeConfirmation")))
    assert response.json() == {"status": "ignored", "reason": "unsubscribe_confirmation"}
    assert aws.urls() == [CERT_URL]


# ─── Azure Monitor ────────────────────────────────────────────────────────────


def test_azure_alert_is_mapped(app):
    assert queued(app, "azure-monitor", AZURE) == {
        "type": "cloud_azure",
        "source": "azure_monitor",
        "org_id": "default",
        "alertname": "test-metricAlertRule",
        "severity": "info",
        "summary": "test-metricAlertRule",
        "description": "Alertruledescription",
        "starts_at": "2025-04-15T18:17:12.851Z",
        "alert_condition": AZURE["data"]["alertContext"]["condition"],
        "alert_target_ids": [STORAGE_ID],
        "resource_type": "storage",
        "resource_id": "test-storageAccount",
        "params": {"resource_group": "test-RG"},
        "labels": {
            "alertname": "test-metricAlertRule",
            "cloud_provider": "azure",
            "monitoring_service": "Platform",
            "signal_type": "Metric",
        },
    }


def test_azure_log_alert_uses_the_configuration_item(app):
    # Same page, "Log alert V2" test action: the target is the workspace.
    log_alert = {"signalType": "Log", "monitoringService": "Log Alerts V2", "alertTargetIDs": [WORKSPACE_ID]}
    vm = f"{SUBSCRIPTION}/resourceGroups/Contoso/providers/Microsoft.Compute/virtualMachines/Contoso"
    context = queued(app, "azure-monitor", azure(**log_alert, configurationItems=["test-computer", vm]))
    assert (context["resource_type"], context["resource_id"]) == ("vm", "Contoso")
    assert context["params"] == {"resource_group": "Contoso"}
    assert context["alert_target_ids"] == [WORKSPACE_ID]

    context = queued(app, "azure-monitor", azure(alertId="2", **log_alert, configurationItems=["test-computer"]))
    assert "resource_type" not in context and "params" not in context


def test_azure_resolved_alert_is_ignored(app):
    # https://learn.microsoft.com/en-us/azure/azure-monitor/alerts/alerts-common-schema (the sample alert)
    resolved = azure(monitorCondition="Resolved", resolvedDateTime="2019-03-22T14:03:16.2246313Z")
    assert post(app, "azure-monitor", resolved).json() == {"status": "ignored", "condition": "Resolved"}
    app.enqueued.assert_not_called()


@pytest.mark.parametrize(
    "payload",
    [
        {"schemaId": "AzureMonitorMetricAlert", "data": {"essentials": {}}},
        {"schemaId": "azureMonitorCommonAlertSchema", "data": {}},
        {"schemaId": "azureMonitorCommonAlertSchema", "data": {"essentials": "text"}},
        {},
    ],
)
def test_azure_without_the_common_schema_is_400_and_names_the_setting(app, payload):
    response = post(app, "azure-monitor", payload)
    assert response.status_code == 400 and "common alert schema" in response.json()["detail"]


@pytest.mark.parametrize(
    "severity, expected",
    [("Sev0", "critical"), ("Sev1", "critical"), ("Sev2", "warning"), ("Sev3", "info"), ("Sev4", "info"), (None, "warning")],
)
def test_azure_severity(app, severity, expected):
    assert queued(app, "azure-monitor", azure(severity=severity))["severity"] == expected


@pytest.mark.parametrize(
    "path, resource_type",
    [
        ("Microsoft.Compute/virtualMachines/n", "vm"),
        ("microsoft.compute/virtualmachines/n", "vm"),
        ("Microsoft.Compute/virtualMachineScaleSets/n/virtualMachines/0", "vmss"),
        ("Microsoft.ContainerService/managedClusters/n", "aks"),
        ("Microsoft.ContainerInstance/containerGroups/n", "aci"),
        ("Microsoft.App/containerApps/n", "container_apps"),
        ("Microsoft.ContainerRegistry/registries/n", "acr"),
        ("Microsoft.Web/sites/n", "app_service"),
        ("Microsoft.Sql/servers/n", "sql"),
        ("Microsoft.DocumentDB/databaseAccounts/n", "cosmosdb"),
        ("Microsoft.Cache/Redis/n", "redis"),
        ("Microsoft.Network/loadBalancers/n", "load_balancer"),
        ("Microsoft.Network/applicationGateways/n", "application_gateway"),
        ("Microsoft.Storage/storageAccounts/n/blobServices/default", "storage"),
        ("Microsoft.ServiceBus/namespaces/n", "service_bus"),
        ("Microsoft.Batch/batchAccounts/n", "batch"),
    ],
)
def test_azure_resource_ids_name_the_resource(app, path, resource_type):
    target = f"{SUBSCRIPTION}/resourceGroups/rg/providers/{path}"
    context = queued(app, "azure-monitor", azure(alertTargetIDs=[SUBSCRIPTION, target]))
    assert (context["resource_type"], context["resource_id"]) == (resource_type, "n")
    assert context["params"] == {"resource_group": "rg"}


@pytest.mark.parametrize("name", ["a b", "a#b", "a\u017fb"])
def test_azure_id_with_an_unusual_resource_name_has_no_resource(app, name):
    target = f"{SUBSCRIPTION}/resourceGroups/rg/providers/Microsoft.Web/sites/{name}"
    context = queued(app, "azure-monitor", azure(alertTargetIDs=[target]))
    assert "resource_type" not in context and "params" not in context
    assert context["alert_target_ids"] == [target]


def test_azure_sql_database_id_names_the_database(app):
    target = f"{SUBSCRIPTION}/resourceGroups/rg/providers/Microsoft.Sql/servers/srv/databases/orders"
    context = queued(app, "azure-monitor", azure(alertTargetIDs=[target]))
    assert (context["resource_type"], context["resource_id"]) == ("sql", "srv")
    assert context["params"] == {"resource_group": "rg", "database_name": "orders"}


# ─── Incident type and metrics ────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name, aws_type, azure_type",
    [("High CPU", "cloud_aws", "cloud_azure"), ("Cryptominer found on host", "security", "security")],
)
def test_cloud_alerts_stay_cloud_incidents_unless_they_are_security(app, name, aws_type, azure_type):
    assert queued(app, "cloudwatch", sns(alarm(AlarmName=name)))["type"] == aws_type
    assert queued(app, "azure-monitor", azure(alertRule=name))["type"] == azure_type


@pytest.mark.parametrize(
    "source, payload",
    [
        ("datadog", lambda text: {**DATADOG, "event_msg": text}),
        ("cloudwatch", lambda text: sns(alarm(AlarmDescription=text))),
        ("azure-monitor", lambda text: azure(description=text)),
    ],
    ids=PAYLOADS,
)
def test_a_long_description_is_cut(app, source, payload):
    assert queued(app, source, payload("x" * 5000))["description"] == "x" * 4000


@EVERY_SOURCE
def test_each_source_has_its_own_metric_label(app, source):
    from services import metrics

    assert queued(app, source, PAYLOADS[source]())["source"] in metrics.INCIDENT_SOURCES
