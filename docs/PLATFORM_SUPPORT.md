# Platform Support Matrix

Complete list of supported platforms, operating systems, and integrations.

## Coverage status

What the agent does for each platform or incident type, and where the rest is tracked (#17):

| Platform / area | Status | How |
|---|---|---|
| AWS, GCP, Azure, Kubernetes, Docker, Helm, ArgoCD | **Built-in** | Collectors and tools (sections below) |
| GitHub Actions, GitLab CI, Jenkins, Bamboo, Azure DevOps | **Built-in** | API collectors and retry tools; failure webhooks for GitHub and GitLab |
| Linux (Debian, RHEL family), Windows Server | **Built-in** | OS-aware server collector over SSH |
| Alertmanager, Grafana | **Built-in** | `POST /webhook/alertmanager`, `/webhook/grafana` |
| PagerDuty (alert ingress) | **Built-in** | `POST /webhook/pagerduty` (V3 subscription, signed) |
| Datadog (alert ingress) | **Built-in** | `POST /webhook/datadog` ([setup](#datadog-ingress)) |
| AWS CloudWatch (alert ingress) | **Built-in** | `POST /webhook/cloudwatch`, an SNS subscription ([setup](#cloudwatch-ingress)) |
| Azure Monitor (alert ingress) | **Built-in** | `POST /webhook/azure-monitor`, common alert schema ([setup](#azure-monitor-ingress)) |
| TLS renewal with certbot | **Built-in** | `renew_certificates` (dry run first; DNS-01 and wildcard) |
| TLS outside certbot (ACM, cert-manager, Cloudflare) | **Manual** | [Runbook template](runbooks/tls-certificate-renewal.md) + manual webhook |
| CircleCI, Bitbucket Pipelines | **Manual**, planned in #76 | [Runbook template](runbooks/ci-circleci-bitbucket-pipelines.md) + `type: cicd` with `raw_logs` |
| DNS (Route 53, Cloudflare) | **Manual**, planned in #75 | [Runbook template](runbooks/dns-route53-cloudflare.md); changes are always human |
| Vault / secrets rotation | **Manual**, planned in #77 | [Runbook template](runbooks/vault-secret-rotation.md); the agent never reads secret values |
| Terraform apply, config management | **Out of scope** for automatic changes (#74) | Plan-only tools + `suggest_fix` |

**Manual** means the incident reaches the agent through `POST /webhook/manual` or an alert route. It
diagnoses using your uploaded runbook and suggests fixes, but has no dedicated API client or
remediation tool. See [runbook templates](runbooks/README.md).

### PagerDuty ingress

1. In PagerDuty: **Integrations → Generic Webhooks (v3) → New Webhook**, URL
   `https://<agent>/webhook/pagerduty`. Subscribe to `incident.triggered` and `incident.reopened`
   (other events are acknowledged and ignored).
2. Copy the subscription's signing secret into `PAGERDUTY_WEBHOOK_SECRET`, or for one org:
   `PATCH /orgs/{org}/config` with `PAGERDUTY_WEBHOOK_SECRET`, and add the custom header `X-Org-ID: <org>`.
3. Incidents on `PAGERDUTY_SERVICE_ID` (where the agent creates its own escalations), and incidents
   whose key is an agent incident ID, are ignored so the two never loop. Retried deliveries of the same
   trigger create one incident.

### Datadog ingress

1. In Datadog: open the **Webhooks** integration and add a webhook with a name and the URL
   `https://<agent>/webhook/datadog`. Leave **Encode as form** unchecked.
2. Set the custom headers. An org with its own `WEBHOOK_SECRET` must send that secret and `X-Org-ID`.
   Leave `X-Org-ID` out only when you send the platform secret for the agent's own `ORG_ID`:

   ```json
   {"Authorization": "Bearer <WEBHOOK_SECRET>", "X-Org-ID": "<org>"}
   ```

3. Set the payload. The agent answers 400 to a payload without `alert_transition`, so Datadog's
   default payload does not work:

   ```json
   {
     "alert_id": "$ALERT_ID",
     "alert_transition": "$ALERT_TRANSITION",
     "alert_cycle_key": "$ALERT_CYCLE_KEY",
     "alert_priority": "$ALERT_PRIORITY",
     "alert_scope": "$ALERT_SCOPE",
     "event_title": "$EVENT_TITLE",
     "event_msg": "$TEXT_ONLY_MSG",
     "hostname": "$HOSTNAME",
     "tags": "$TAGS",
     "link": "$LINK",
     "date": "$DATE"
   }
   ```

4. Add `@webhook-<name>` to the message of each monitor the agent should handle. `Triggered` and
   `Re-Triggered` alerts become incidents; other transitions are acknowledged and ignored. A re-trigger
   of the same firing within `ALERT_DEDUPE_WINDOW_SEC` does not create a second incident.
5. Tag monitors with `service:`, `kube_namespace:`, `pod_name:` and `host:` where they apply, so the
   agent knows where to look. The agent uses the host only when it is a host name. A server alert
   without one is checked on the agent's own machine.

### CloudWatch ingress

SNS cannot send custom headers, so the secret is part of the URL. Anyone who can read the subscription can
see it, so prefer an org's own secret (`PATCH /orgs/{org}/config` with `WEBHOOK_SECRET`) to the platform
one, and make it URL-safe: `openssl rand -hex 32`. The agent hides the token in its own access log; a
reverse proxy in front of it logs the full URL unless you configure it not to.

1. Create a standard SNS topic, or use one your alarms already notify. Optionally set its
   `SignatureVersion` attribute to `2`, so that SNS signs with SHA256 instead of SHA1.
2. Add an **HTTPS** subscription with the endpoint
   `https://<agent>/webhook/cloudwatch?token=<secret>&org_id=<org>`. An org's own secret always needs
   `org_id`, also for the agent's own `ORG_ID`. Leave it out only when you use the platform secret for
   that org. Leave **raw message delivery** off: it removes the signature.
3. The agent verifies the confirmation message and confirms the subscription itself. For this and for the
   signing certificate it needs outbound HTTPS to `sns.<region>.amazonaws.com`.
4. Set the topic as the notification for the **In alarm** state of your alarms. Other states are
   acknowledged and ignored.

The agent looks the alarm's resource up in its own `AWS_REGION`.

### Azure Monitor ingress

Action groups cannot send custom headers either, so the advice above about the secret in the URL applies
here too.

1. In Azure Monitor: **Alerts → Action groups → Create**, and add an action of type **Webhook** with the URI
   `https://<agent>/webhook/azure-monitor?token=<secret>&org_id=<org>`. An org's own secret always needs
   `org_id`, also for the agent's own `ORG_ID`. Leave it out only when you use the platform secret for
   that org.
2. Enable the **common alert schema** for that action. Other schemas are refused with 400.
3. Attach the action group to your alert rules. `Fired` alerts become incidents; `Resolved` ones are
   acknowledged and ignored.

The agent looks the alert's resource up in its own `AZURE_SUBSCRIPTION_ID`.

## Cloud Providers

| Provider | Supported | Collector | Services |
|----------|-----------|-----------|----------|
| Amazon Web Services (AWS) | Yes | `collectors/aws.py` | EC2, EKS, ECS/Fargate, ECR, Lambda, RDS, ElastiCache, DynamoDB, ALB/ELB, VPC, S3, SQS, SNS, Auto Scaling, Elastic Beanstalk, App Runner, Batch, CloudWatch |
| Google Cloud Platform (GCP) | Yes | `collectors/gcp.py` | GCE VMs, GKE, Cloud Run, Cloud Functions, Cloud SQL, Artifact Registry, Cloud Storage, Load Balancers, Memorystore, Pub/Sub, Cloud Composer, Instance Groups, Firestore |
| Microsoft Azure | Yes | `collectors/azure.py` | VMs, VMSS, AKS, ACI, Container Apps, ACR, App Service, Functions, SQL*, Cosmos DB*, Redis*, Load Balancers, Storage, Service Bus, Batch |

\* **Database/cache services optional** — disabled unless `ENABLE_DATABASE_COLLECTION=true` (default: false)

**Full service registry:** `collectors/cloud_registry.py`  
**Database policy:** `collectors/database_policy.py`

### AWS Details

**Supported Services:**

| Category | Resource Types |
|----------|----------------|
| **VMs** | `ec2` |
| **Kubernetes** | `eks`, `eks_nodegroup` |
| **Containers** | `ecs`, `fargate`, `ecr`, `apprunner`, `batch` |
| **Serverless** | `lambda` |
| **Databases** | `rds`, `elasticache`, `dynamodb` |
| **Networking** | `alb`, `elb`, `vpc` |
| **Storage/Messaging** | `s3`, `sqs`, `sns` |
| **Scaling** | `autoscaling`, `elasticbeanstalk` |
| **Monitoring** | `cloudwatch` |

**Example — EKS cluster:**
```python
from collectors.aws import AWSCollector

collector = AWSCollector()
data = await collector.collect("eks", "my-production-cluster")
```

**Example — EC2 VM:**
```python
data = await collector.collect("ec2", "i-1234567890abcdef")
```

**Example — ECS/Fargate task:**
```python
data = await collector.collect("ecs", "arn:aws:ecs:...", cluster="prod-cluster")
```

### GCP Details

**Supported Services:**

| Category | Resource Types |
|----------|----------------|
| **VMs** | `gce`, `compute` (alias) |
| **Kubernetes** | `gke`, `gke_nodepool` |
| **Containers** | `cloud_run`, `artifact_registry` |
| **Serverless** | `cloud_function` |
| **Databases** | `cloud_sql`, `firestore`, `memorystore` |
| **Networking** | `load_balancer` |
| **Storage/Messaging** | `cloud_storage`, `pubsub` |
| **Orchestration** | `cloud_composer`, `instance_group` |

**Example — GKE cluster:**
```python
from collectors.gcp import GCPCollector

collector = GCPCollector()
data = await collector.collect(
    "gke", "my-cluster",
    cluster="my-cluster", zone="us-central1-a"
)
```

**Example — GCE VM:**
```python
data = await collector.collect("gce", "web-server-01", zone="us-central1-a")
```

### Azure Details

**Supported Services:**

| Category | Resource Types |
|----------|----------------|
| **VMs** | `vm`, `vmss` |
| **Kubernetes** | `aks` |
| **Containers** | `aci`, `container_instance`, `container_apps`, `acr` |
| **App Hosting** | `app_service`, `function` |
| **Databases** | `sql`, `cosmosdb`, `redis` |
| **Networking** | `load_balancer`, `application_gateway` |
| **Storage/Messaging** | `storage`, `service_bus` |
| **Batch** | `batch` |

**Example — AKS cluster:**
```python
from collectors.azure import AzureCollector

collector = AzureCollector()
data = await collector.collect(
    "aks", "prod-aks",
    resource_group="production-rg"
)
```

**Example — Azure VM:**
```python
data = await collector.collect("vm", "web-vm-01", resource_group="production-rg")
```

**Example — Azure Container Instances:**
```python
data = await collector.collect("aci", "api-container-group", resource_group="production-rg")
```

---

## Operating Systems

| OS | Versions | Collector | Features |
|----|----------|-----------|----------|
| Linux (Ubuntu/Debian) | All | `collectors/server.py` | Full diagnostics, systemd, apt |
| RHEL/CentOS | 7, 8, 9 | `collectors/server.py` | Full diagnostics, systemd, yum/dnf, SELinux |
| Amazon Linux | 1, 2, 2023 | `collectors/server.py` | Full diagnostics, systemd |
| Windows Server | 2016, 2019, 2022 | `collectors/server.py` | PowerShell diagnostics, Event Logs |

### Linux (Ubuntu/Debian) Support

**Diagnostics Collected:**
- OS info: `uname`, distribution, kernel version
- CPU: Usage, load average, core count
- Memory: Usage, swap, cache, buffers
- Disk: Usage, I/O stats, inode usage
- Network: Connections, listening ports, interfaces
- Processes: Top CPU/memory consumers
- Services: systemd units, failed services
- Logs: journalctl errors, kernel errors

**Commands Run:**
```bash
uname -a
free -h
df -h
ps aux --sort=-%cpu
systemctl list-units --state=failed
journalctl -p err -n 50
ss -tlnp
ip addr show
```

### RHEL/CentOS Support

**Additional Features:**
- SELinux status and denials
- firewalld configuration
- yum/dnf update checks
- Red Hat subscription status

**Commands Run:**
```bash
cat /etc/redhat-release
sestatus
systemctl status firewalld
yum check-update
```

### Windows Server Support

**Diagnostics Collected:**
- OS info: Version, build, uptime
- CPU: Usage, processor info
- Memory: Total, available, committed
- Disk: Logical disks, free space
- Processes: Top memory consumers
- Services: Running and stopped services
- Network: Connections, listening ports
- Event Logs: System/Application errors and warnings
- Firewall: Status across all profiles
- Scheduled tasks: Status

**Commands Run:**
```powershell
systeminfo
wmic cpu get name,numberofcores
Get-Process | Sort-Object WorkingSet -Descending
Get-Service | Where-Object {$_.Status -eq 'Running'}
Get-EventLog -LogName System -EntryType Error -Newest 20
netstat -ano | findstr LISTENING
ipconfig /all
```

---

## CI/CD Platforms

| Platform | Supported | Collector | Features |
|----------|-----------|-----------|----------|
| GitHub Actions | Yes | `collectors/github.py` | Workflow failures, check runs, deployment status |
| GitLab CI/CD | Yes | `collectors/gitlab.py` | Pipeline failures, job logs, runner issues |
| Jenkins | Yes | `collectors/jenkins.py` | Build failures, console logs, plugin issues |
| Bamboo | Yes | `collectors/bamboo.py` | Build failures, version check/increment, Specs PRs |
| Azure DevOps | Yes | `collectors/azure_devops.py` | Pipeline failures, release issues |
| ArgoCD | Yes | `collectors/argocd.py` | Sync failures, health status, rollbacks |

### GitHub Actions

**Capabilities:**
- Webhook integration for workflow events
- Fetch workflow run logs
- Check run status analysis
- Deployment status tracking
- Re-run failed jobs (`POST /repos/{owner}/{repo}/actions/runs/{id}/rerun-failed-jobs`)

**Setup:**
```
Repository Settings → Webhooks → Add webhook
URL: $AGENT_URL/webhook/github
Content type: application/json
Events: Workflow runs
```

### GitLab CI/CD

**Capabilities:**
- Webhook integration for pipeline events
- Fetch job logs and traces
- Pipeline failure analysis
- Deployment tracking

**Setup:**
```
Project Settings → Webhooks → Add webhook
URL: $AGENT_URL/webhook/gitlab
Events: Pipeline events (agent handles failed pipelines)
```

### Jenkins

**Capabilities:**
- Manual webhook ingress via `/webhook/manual`
- Console log parsing
- Build failure analysis
- Plugin issue detection
- PR of Jenkinsfile on `JENKINS_SCM_REPO` (GitHub/GitLab/Azure)

**Setup:**
```groovy
// Jenkinsfile
post {
  failure {
    sh "curl -X POST $AGENT_URL/webhook/manual -H 'Content-Type: application/json' -d '{\"type\": \"cicd\", \"labels\": {\"cicd_platform\": \"jenkins\"}}'"
  }
}
```

### Bamboo

**Capabilities:**
- Manual incident trigger and build-log collection
- Queue a new build (`POST /rest/api/latest/queue/{PROJECT}-{PLAN}`)
- Version check: plan variable + latest ResultResource (`GET .../result/{PROJECT}-{PLAN}-latest`)
- Patch increment: bump `version` (or `BAMBOO_VERSION_VARIABLE`), PUT, then queue
- PR against `BAMBOO_SPECS_REPO` (Bamboo has no native PR API)

**REST (PlanResource / ResultResource / QueueResource):**
```
GET  /rest/api/latest/plan/{PROJECT}-{PLAN}/variables/{name}
GET  /rest/api/latest/result/{PROJECT}-{PLAN}-latest
PUT  /rest/api/latest/plan/{PROJECT}-{PLAN}/variables/{name}   body: {"name":"...","value":"..."}
POST /rest/api/latest/queue/{PROJECT}-{PLAN}?bamboo.variable.{name}=1.4.1
```

Fallback version check if `/variables/{name}` is unavailable:

```
GET /rest/api/latest/plan/{PROJECT}-{PLAN}?expand=variableContext
```

**Setup:**
```bash
# .env
BAMBOO_URL=https://bamboo.yourcompany.com
BAMBOO_USERNAME=admin
BAMBOO_PASSWORD=...
BAMBOO_VERSION_VARIABLE=version
BAMBOO_SCM_PROVIDER=github
BAMBOO_SPECS_REPO=your-org/bamboo-specs
```

```bash
curl -X POST $AGENT_URL/webhook/manual \
  -H "Content-Type: application/json" \
  -d '{"type":"cicd","source":"bamboo","plan_key":"PROJ-PLAN"}'
```

### ArgoCD

**Capabilities:**
- Application health monitoring
- Sync status tracking
- Resource health analysis
- Automatic rollback on failures

**Setup:**
```yaml
# argocd application
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: myapp
  annotations:
    notifications.argoproj.io/subscribe.on-sync-failed.webhook: devops-ai-agent
```

---

## Container Orchestration

| Platform | Supported | Collector | Features |
|----------|-----------|-----------|----------|
| Kubernetes | Yes | `collectors/k8s.py` | Pod issues, events, logs, resource metrics |
| Docker | Yes | `collectors/docker.py` | Container health, image issues, network |
| OpenShift | Yes | Via K8s collector | Full K8s support + OpenShift-specific resources |
| EKS (AWS) | Yes | Via K8s + AWS collectors | Cluster issues, node problems |
| GKE (GCP) | Yes | Via K8s + GCP collectors | Cluster issues, node pools |
| AKS (Azure) | Yes | Via K8s + Azure collectors | Cluster issues, node problems |

### Kubernetes

**Issues Detected:**
- CrashLoopBackOff: Container crashes repeatedly
- ImagePullBackOff: Cannot pull container image
- OOMKilled: Out of memory
- Pending: Cannot schedule pod
- ConfigMap/Secret errors: Missing or invalid configuration
- Resource limits: CPU/memory constraints
- Network issues: Service unavailable

**Data Collected:**
- Pod status and events
- Container logs (last 100 lines)
- Resource usage (CPU, memory)
- ConfigMaps and Secrets (metadata only)
- Service endpoints
- Deployment/StatefulSet status
- Node conditions

**Example:**
```python
from collectors.k8s import K8sCollector

collector = K8sCollector()
data = await collector.collect({
    "namespace": "production",
    "pod_name": "api-service-xyz"
})
```

### Docker

**Capabilities:**
- Container health checks
- Image pull issues
- Volume problems
- Network connectivity
- Resource usage

---

## Monitoring Integration

| System | Integration Method | Setup Difficulty |
|--------|-------------------|------------------|
| Prometheus/AlertManager | Webhook receiver | Easy |
| Datadog | Webhook with a custom payload → `POST /webhook/datadog` ([setup](#datadog-ingress)) | Easy |
| AWS CloudWatch | SNS HTTPS subscription → `POST /webhook/cloudwatch` ([setup](#cloudwatch-ingress)) | Easy |
| Azure Monitor | Action group webhook → `POST /webhook/azure-monitor` ([setup](#azure-monitor-ingress)) | Easy |
| PagerDuty | V3 webhook → `POST /webhook/pagerduty` (triggered and reopened incidents), plus outgoing escalation | Easy |
| Grafana | Alert notification channel | Easy |

### Prometheus/AlertManager

**Configuration:**
```yaml
# alertmanager.yml
receivers:
  - name: 'devops-ai-agent'
    webhook_configs:
      - url: 'https://agent.company.com/webhook'
        send_resolved: true

route:
  receiver: 'devops-ai-agent'
```

---

## DevOps Tool Integration

| Category | Tools | Integration |
|----------|-------|-------------|
| **Version Control** | GitHub, GitLab, Bitbucket Cloud | Built-in PR/MR webhooks and API tools |
| **CI/CD** | Jenkins, GitHub Actions, GitLab CI, Azure DevOps, Bamboo | Built-in API log collectors and retry/rebuild tools; failure webhooks for GitHub Actions and GitLab CI; manual webhook ingress for Jenkins, Azure DevOps and Bamboo |
| **Container Registry** | Docker Hub, ECR, GCR, Artifact Registry, ACR | Built-in ECR/Artifact Registry/ACR collectors; no dedicated Docker Hub or GCR API client |
| **Infrastructure as Code** | Terraform, CloudFormation, ARM templates | Built-in Terraform validate/plan CLI tools; no dedicated CloudFormation or ARM template tools |
| **Configuration Management** | Ansible, Chef, Puppet | No dedicated collectors or tools |
| **Service Mesh** | Istio, Linkerd | Generic Kubernetes pod/log/event diagnostics; no mesh-specific collector or tool |
| **API Gateway** | Kong, Ambassador, Nginx | Built-in Nginx diagnostics/configuration/reload tools; no dedicated Kong or Ambassador integration |
| **Secrets Management** | Vault, AWS Secrets Manager, Azure Key Vault | No dedicated secret-store API integration |

---

## Requirements by Platform

### Minimum Requirements

**For All Platforms:**
- Python 3.10+
- 2GB RAM
- Network access to monitored systems

**For Kubernetes:**
- `kubectl` configured
- RBAC permissions (read pods, logs, events)
- kubeconfig file

**For AWS:**
- AWS credentials configured
- IAM permissions (read-only)
- AWS CLI (optional)

**For GCP:**
- GCP credentials configured
- IAM permissions (read-only)
- gcloud CLI (optional)

**For Azure:**
- Azure credentials configured
- RBAC permissions (reader)
- Azure CLI (optional)

**For Windows:**
- PowerShell 5.1+
- Administrator privileges for service management

---

## Adding New Platforms

To add support for a new platform:

1. **Create Collector** (`collectors/new_platform.py`):
```python
class NewPlatformCollector:
    async def collect(self, incident_data: dict) -> dict:
        # Collect diagnostics
        return {"status": "...", "logs": "..."}
```

2. **Register in Classifier** (`agent/classifier.py`):
```python
def classify_issue(alertname, labels):
    if "newplatform" in alertname.lower():
        return "newplatform"
```

3. **Add Tools** (`tools/new_platform_tools.py`):
```python
def fix_newplatform_issue(issue_type):
    # Implement fix
    pass
```

4. **Update Documentation**:
- Add to this file
- Update README.md
- Create examples

**See [CONTRIBUTING.md](CONTRIBUTING.md) for detailed guide.**

---

## Platform-Specific Notes

### Multi-Cloud Considerations

- Agent can monitor multiple clouds simultaneously
- Credentials must be configured for each cloud
- Cross-cloud incident correlation supported
- Unified documentation across clouds

### Hybrid Environments

- Mix of on-premise and cloud supported
- VPN/bastion configuration may be needed
- Network connectivity is critical
- Consider agent per environment

### Air-Gapped Environments

- Deploy agent within air-gapped network
- Configure internal image registries
- Use internal documentation storage
- Email may need internal SMTP server

---

## Feature Comparison

| Feature | AWS | GCP | Azure | K8s | Linux | Windows | RHEL |
|---------|-----|-----|-------|-----|-------|---------|------|
| Health Checks | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Log Collection | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Metrics | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Auto-Remediation | Yes | Yes | Yes | Yes | Yes | Partial | Yes |
| Compliance Checks | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Security Scanning | Yes | Yes | Yes | Yes | Yes | Yes | Yes |

---

## Testing Platform Support

Each collector has unit tests:

```bash
# Test all collectors
pytest tests/test_basic.py -v

# Test specific platform
pytest tests/test_basic.py::TestK8sCollector -v

# Test with real credentials (careful!)
pytest tests/integration/ -v
```

---

## Roadmap

**Coming Soon:**
- VMware vSphere support
- Oracle Cloud Infrastructure
- Alibaba Cloud
- DigitalOcean
- Heroku
- IBM Cloud

**Want a platform added?** Open an issue or submit a PR!

---

For questions or issues with platform support, see [CONTRIBUTING.md](CONTRIBUTING.md).
