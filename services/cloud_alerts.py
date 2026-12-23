"""
Map Datadog, CloudWatch and Azure Monitor alerts to the agent's incident context.

Pure functions, no I/O. The payloads are untrusted JSON, so a field of an unexpected
type counts as missing.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional, Pattern, Tuple

from agent.classifier import classify_issue

MAX_DESCRIPTION = 4000


class PayloadError(ValueError):
    """The payload is not the expected format; the message names the setting to fix."""


class CloudAlert(NamedTuple):
    """One alert: either ``ignored`` says why there is nothing to do, or the rest is set."""

    context: Dict[str, Any] = {}
    identity: Dict[str, str] = {}  # what the alert deduper compares: fingerprint and startsAt
    ignored: Optional[Dict[str, str]] = None


def _text(value: Any) -> str:
    """A string or number as stripped text, or "" for any other JSON type."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    # JSON can hold a lone surrogate, which no response or storage backend can encode.
    return str(value).strip().encode("utf-8", "replace").decode("utf-8")


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _cloud_type(name: str, labels: Dict[str, str], cloud: str) -> str:
    """``cloud``, unless it is a security alert.

    The classifier's keywords would make "High CPU" a server incident, and one with no
    host inspects the agent's own machine.
    """
    return "security" if classify_issue(name, labels) == "security" else cloud


# ─── Datadog ──────────────────────────────────────────────────────────────────

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_SERVICE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]*")
_DATADOG_SEVERITY = {"P1": "critical", "P2": "critical", "P4": "info", "P5": "info"}


def _datadog_labels(tags: str) -> Dict[str, str]:
    labels: Dict[str, str] = {}
    for tag in tags.split(","):
        key, _, value = (part.strip() for part in tag.partition(":"))
        if key and value:
            labels.setdefault(key, value)
    for tag, label in (("kube_namespace", "namespace"), ("pod_name", "pod")):
        if tag in labels:
            labels[label] = labels[tag]
    return labels


def _first_name(pattern: Pattern[str], *values: str) -> Optional[str]:
    """The first value that is a name as a whole, or None."""
    return next(filter(pattern.fullmatch, values), None)


def _epoch_ms_to_iso(value: str) -> Optional[str]:
    try:
        return datetime.fromtimestamp(int(value) / 1000, tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def datadog_alert(payload: Dict[str, Any]) -> CloudAlert:
    """Map the custom payload documented in docs/PLATFORM_SUPPORT.md."""
    if "alert_transition" not in payload:
        raise PayloadError(
            "alert_transition is missing: set the custom payload from docs/PLATFORM_SUPPORT.md "
            "on the Datadog webhook"
        )
    transition = _text(payload["alert_transition"])
    if transition not in ("Triggered", "Re-Triggered"):
        return CloudAlert(ignored={"transition": transition})
    alert_id = _text(payload.get("alert_id"))
    if not alert_id:
        raise PayloadError(
            'alert_id is empty: set it to "$ALERT_ID" in the custom payload of the Datadog webhook'
        )

    title = _text(payload.get("event_title"))
    tags = _text(payload.get("tags"))
    labels = {**_datadog_labels(tags), "alertname": title}
    context = {
        "type": classify_issue(title, labels),
        "source": "datadog",
        "alertname": title,
        "severity": _DATADOG_SEVERITY.get(_text(payload.get("alert_priority")), "warning"),
        "namespace": _first_name(_NAME, labels.get("namespace", "")),
        "pod": _first_name(_NAME, labels.get("pod", "")),
        "service": _first_name(_SERVICE_NAME, labels.get("service", "")),
        "node": _first_name(_NAME, labels.get("host", ""), _text(payload.get("hostname"))),
        "summary": title,
        "description": _text(payload.get("event_msg"))[:MAX_DESCRIPTION],
        "html_url": _text(payload.get("link")) or None,
        "starts_at": _epoch_ms_to_iso(_text(payload.get("date"))),
        "labels": labels,
    }
    # The cycle key lasts from trigger to resolve, so a Re-Triggered is a repeat and a new firing
    # is not. The scope tells the groups of a multi alert apart.
    scope = _text(payload.get("alert_scope")) or tags
    fingerprint = f"datadog:{alert_id}:{_text(payload.get('alert_cycle_key'))}:{scope}"
    return CloudAlert(context, {"fingerprint": fingerprint, "startsAt": ""})


# ─── CloudWatch ───────────────────────────────────────────────────────────────

# (metric namespace, dimension) -> collectors/aws.py type, only where the dimension's value is what
# that collector takes. Within one metric, the first row that matches wins.
_AWS_RESOURCES = {
    ("AWS/EC2", "InstanceId"): "ec2",
    ("AWS/EC2", "AutoScalingGroupName"): "autoscaling",
    ("AWS/AutoScaling", "AutoScalingGroupName"): "autoscaling",
    ("AWS/Lambda", "FunctionName"): "lambda",
    ("AWS/RDS", "DBInstanceIdentifier"): "rds",
    ("AWS/ElastiCache", "CacheClusterId"): "elasticache",
    ("AWS/DynamoDB", "TableName"): "dynamodb",
    ("AWS/S3", "BucketName"): "s3",
    ("AWS/ELB", "LoadBalancerName"): "elb",
    ("AWS/ApplicationELB", "LoadBalancer"): "alb",
    ("AWS/ElasticBeanstalk", "EnvironmentName"): "elasticbeanstalk",
    ("ContainerInsights", "ClusterName"): "eks",
    ("AWS/EKS", "ClusterName"): "eks",
    ("AWS/Logs", "LogGroupName"): "cloudwatch",
}


def _alarm_metrics(trigger: Dict[str, Any]) -> List[Tuple[str, Dict[str, str]]]:
    """Namespace and dimensions of each metric: the alarm's own, or those of a metric-math alarm."""
    metrics = [trigger]
    for query in _list(trigger.get("Metrics")):
        metrics.append(_dict(_dict(_dict(query).get("MetricStat")).get("Metric")))
    result = []
    for metric in metrics:
        dimensions = {}
        for entry in map(_dict, _list(metric.get("Dimensions"))):
            name, value = _text(entry.get("name")), _text(entry.get("value"))
            if name and value:
                dimensions[name] = value
        result.append((_text(metric.get("Namespace")), dimensions))
    return result


def _aws_resource(metrics: List[Tuple[str, Dict[str, str]]], arn: List[str]) -> Dict[str, str]:
    """``resource_type`` and ``resource_id`` of the first metric that names a resource."""
    for metric_namespace, dimensions in metrics:
        for (namespace, dimension), resource_type in _AWS_RESOURCES.items():
            if namespace != metric_namespace or dimension not in dimensions:
                continue
            resource_id = dimensions[dimension]
            if resource_type == "alb":  # the value is "app/<name>/<id>", the collector takes an ARN
                if not arn:
                    continue
                balancer = f"{arn[3]}:{arn[4]}:loadbalancer/{resource_id}"
                resource_id = f"arn:{arn[1]}:elasticloadbalancing:{balancer}"
            return {"resource_type": resource_type, "resource_id": resource_id}
    return {}


def cloudwatch_alert(message: Dict[str, Any]) -> CloudAlert:
    """Map the CloudWatch alarm in a verified SNS notification."""
    try:
        alarm = _dict(json.loads(message["Message"]))
    except (ValueError, RecursionError):
        alarm = {}
    name = _text(alarm.get("AlarmName"))
    if not name:  # a topic can carry other messages
        return CloudAlert(ignored={"reason": "not_a_cloudwatch_alarm"})
    state = _text(alarm.get("NewStateValue"))
    if state != "ALARM":
        return CloudAlert(ignored={"state": state})

    alarm_arn = _text(alarm.get("AlarmArn"))
    arn = alarm_arn.split(":", 6)
    if len(arn) != 7 or not all(arn):
        arn = []
    metrics = _alarm_metrics(_dict(alarm.get("Trigger")))
    labels = {"alertname": name, "cloud_provider": "aws"}
    contributor = _dict(alarm.get("AlarmContributorAttributes"))
    for dimensions in [dimensions for _, dimensions in metrics] + [contributor]:
        for key, value in dimensions.items():
            if _text(key) and _text(value):
                labels.setdefault(_text(key), _text(value))

    details = [_text(alarm.get("AlarmDescription")), _text(alarm.get("NewStateReason"))]
    started = _text(alarm.get("StateChangeTime"))
    context = {
        "type": _cloud_type(name, labels, "cloud_aws"),
        "source": "cloudwatch",
        "alertname": name,
        "severity": "warning",
        "summary": _text(message.get("Subject")) or name,
        "description": "\n".join(filter(None, details))[:MAX_DESCRIPTION],
        "starts_at": started or None,
        "region": arn[3] if arn else None,  # the Region field is a display name
        "account_id": _text(alarm.get("AWSAccountId")) or None,
        "alarm_arn": alarm_arn or None,
        **_aws_resource(metrics, arn),
        "labels": labels,
    }
    if _text(alarm.get("AlarmRule")):
        context["alarm_rule"] = _text(alarm["AlarmRule"])
    fingerprint = f"cloudwatch:{alarm_arn or name}:{_text(alarm.get('AlarmContributorId'))}"
    return CloudAlert(context, {"fingerprint": fingerprint, "startsAt": started})


# ─── Azure Monitor ────────────────────────────────────────────────────────────

_AZURE_SEVERITY = {"Sev0": "critical", "Sev1": "critical", "Sev3": "info", "Sev4": "info"}
_AZURE_ID = re.compile(
    r"/subscriptions/[^/]+/resourceGroups/([^/]+)"
    r"/providers/([^/]+/[^/]+)/([A-Za-z0-9._()-]+)(?:/(.+))?",
    re.IGNORECASE | re.ASCII,
)
# ARM type -> collectors/azure.py type. A function app is a site too, and is read as an app service.
_AZURE_RESOURCES = {
    "microsoft.compute/virtualmachines": "vm",
    "microsoft.compute/virtualmachinescalesets": "vmss",
    "microsoft.containerservice/managedclusters": "aks",
    "microsoft.containerinstance/containergroups": "aci",
    "microsoft.app/containerapps": "container_apps",
    "microsoft.containerregistry/registries": "acr",
    "microsoft.web/sites": "app_service",
    "microsoft.sql/servers": "sql",
    "microsoft.documentdb/databaseaccounts": "cosmosdb",
    "microsoft.cache/redis": "redis",
    "microsoft.network/loadbalancers": "load_balancer",
    "microsoft.network/applicationgateways": "application_gateway",
    "microsoft.storage/storageaccounts": "storage",
    "microsoft.servicebus/namespaces": "service_bus",
    "microsoft.batch/batchaccounts": "batch",
}


def _azure_resource(resource_ids: List[str]) -> Dict[str, Any]:
    """``resource_type``, ``resource_id`` and ``params`` of the first ID we have a collector for."""
    for resource_id in resource_ids:
        match = _AZURE_ID.fullmatch(resource_id)
        resource_type = _AZURE_RESOURCES.get(match[2].lower()) if match else None
        if not match or not resource_type:
            continue
        params = {"resource_group": match[1]}
        child = (match[4] or "").split("/")
        if resource_type == "sql" and len(child) > 1 and child[0].lower() == "databases":
            params["database_name"] = child[1]
        return {"resource_type": resource_type, "resource_id": match[3], "params": params}
    return {}


def azure_monitor_alert(payload: Dict[str, Any]) -> CloudAlert:
    """Map an alert in the Azure Monitor common alert schema."""
    data = _dict(payload.get("data"))
    essentials = data.get("essentials")
    if payload.get("schemaId") != "azureMonitorCommonAlertSchema" or not isinstance(
        essentials, dict
    ):
        raise PayloadError(
            "Not the common alert schema: enable the common alert schema on the webhook action "
            "of the action group"
        )
    condition = _text(essentials.get("monitorCondition"))
    if condition != "Fired":
        return CloudAlert(ignored={"condition": condition})

    rule = _text(essentials.get("alertRule"))
    fired = _text(essentials.get("firedDateTime"))
    labels = {
        "alertname": rule,
        "cloud_provider": "azure",
        "monitoring_service": _text(essentials.get("monitoringService")),
        "signal_type": _text(essentials.get("signalType")),
    }
    targets = [_text(item) for item in _list(essentials.get("alertTargetIDs")) if _text(item)]
    # A log alert targets the workspace; the resource it is about can be in configurationItems.
    items = [_text(item) for item in _list(essentials.get("configurationItems"))]
    context = {
        "type": _cloud_type(rule, labels, "cloud_azure"),
        "source": "azure_monitor",
        "alertname": rule,
        "severity": _AZURE_SEVERITY.get(_text(essentials.get("severity")), "warning"),
        "summary": rule,
        "description": _text(essentials.get("description"))[:MAX_DESCRIPTION],
        "starts_at": fired or None,
        "alert_target_ids": targets,
        **_azure_resource(targets + items),
        "labels": labels,
    }
    alert_condition = _dict(data.get("alertContext")).get("condition")
    if isinstance(alert_condition, dict):
        context["alert_condition"] = alert_condition
    identity = _text(essentials.get("alertId")) or f"{rule}:{fired}"
    return CloudAlert(context, {"fingerprint": f"azure-monitor:{identity}", "startsAt": ""})
