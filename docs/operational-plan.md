# KubeGate Operational Plan

## Install Order

### Phase 1: Prerequisites

1. **PostgreSQL** — Deploy or provision a PostgreSQL instance for Keto.
   - Production: Use a managed PostgreSQL service (RDS, CloudSQL, etc.) or a HA PostgreSQL operator (Zalando, CrunchyData).
   - Create database `keto` with a dedicated user.
   - Enable TLS for connections.

2. **cert-manager** (optional but recommended) — For automated TLS certificate management.
   ```bash
   kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.16.0/cert-manager.yaml
   ```

3. **Kyverno** — Install the admission controller.
   ```bash
   kubectl apply -f https://github.com/kyverno/kyverno/releases/download/v1.13.0/install.yaml
   ```

4. **Cilium** — Should already be installed as the CNI. Verify:
   ```bash
   cilium status
   ```

### Phase 2: KubeGate System Namespace

5. **Create namespace:**
   ```bash
   kubectl apply -f deploy/webhook/namespace.yaml
   ```

6. **Generate TLS certificates** for the webhook:
   ```bash
   # Option A: cert-manager
   kubectl apply -f deploy/webhook/certificate.yaml

   # Option B: Manual (for air-gapped)
   # Generate CA
   openssl genrsa -out kubegate-ca.key 4096
   openssl req -x509 -new -nodes -key kubegate-ca.key -sha256 -days 3650 \
     -out kubegate-ca.pem -subj "/CN=KubeGate CA"

   # Generate server cert
   openssl genrsa -out kubegate-server.key 2048
   openssl req -new -key kubegate-server.key \
     -out kubegate-server.csr \
     -subj "/CN=kubegate-authz.kubegate-system.svc.cluster.local"
   openssl x509 -req -in kubegate-server.csr -CA kubegate-ca.pem \
     -CAkey kubegate-ca.key -CAcreateserial -out kubegate-server.pem \
     -days 365 -sha256 \
     -extfile <(echo "subjectAltName=DNS:kubegate-authz.kubegate-system.svc.cluster.local,DNS:kubegate-authz.kubegate-system.svc")

   # Create Kubernetes secret
   kubectl create secret tls kubegate-authz-tls \
     -n kubegate-system \
     --cert=kubegate-server.pem \
     --key=kubegate-server.key

   # Generate API server client cert (for mTLS)
   openssl genrsa -out kubegate-client.key 2048
   openssl req -new -key kubegate-client.key \
     -out kubegate-client.csr \
     -subj "/CN=kube-apiserver"
   openssl x509 -req -in kubegate-client.csr -CA kubegate-ca.pem \
     -CAkey kubegate-ca.key -CAcreateserial -out kubegate-client.pem \
     -days 365 -sha256
   ```

### Phase 3: Ory Keto

7. **Deploy Keto:**
   ```bash
   # Create config
   kubectl create configmap keto-config -n kubegate-system \
     --from-file=config.yaml=deploy/keto/keto-config.yaml

   # Create namespace model
   kubectl create configmap keto-namespaces -n kubegate-system \
     --from-file=namespaces/opl-model.ts=deploy/keto/opl-model.ts

   # Apply deployment
   kubectl apply -f deploy/keto/deployment.yaml
   ```

8. **Run Keto migrations:**
   ```bash
   kubectl run keto-migrate --rm -it --restart=Never \
     -n kubegate-system \
     --image=oryd/keto:v0.13.0 \
     -- migrate up --config /etc/keto/config.yaml --yes
   ```

9. **Load initial relationship tuples:**
   ```bash
   # Use the Keto write API or CLI to create initial tuples
   # See docs/keto-design.md for tuple examples
   ```

### Phase 4: KubeGate Webhook

10. **Create webhook config:**
    ```bash
    kubectl create configmap kubegate-authz-config -n kubegate-system \
      --from-file=config.json=config.example.json
    ```

11. **Deploy webhook:**
    ```bash
    kubectl apply -f deploy/webhook/serviceaccount.yaml
    kubectl apply -f deploy/webhook/deployment.yaml
    kubectl apply -f deploy/webhook/service.yaml
    kubectl apply -f deploy/webhook/pdb.yaml
    kubectl apply -f deploy/webhook/networkpolicy.yaml
    ```

12. **Verify webhook is healthy:**
    ```bash
    kubectl get pods -n kubegate-system -l app.kubernetes.io/name=kubegate-authz
    kubectl logs -n kubegate-system -l app.kubernetes.io/name=kubegate-authz
    ```

### Phase 5: API Server Configuration

**WARNING**: This step modifies the API server authorization chain. Follow the break-glass procedure below before proceeding.

13. **Distribute certificates to control plane nodes:**
    ```bash
    # Copy to each control plane node:
    # /etc/kubernetes/pki/kubegate-ca.pem
    # /etc/kubernetes/pki/kubegate-client.pem
    # /etc/kubernetes/pki/kubegate-client-key.pem
    ```

14. **Deploy AuthorizationConfiguration:**
    ```bash
    # Copy to each control plane node:
    # /etc/kubernetes/authorization-config.yaml
    # /etc/kubernetes/kubegate-webhook-kubeconfig.yaml
    ```

15. **Update API server flags:**
    ```
    # Remove any existing --authorization-mode flags
    # Add:
    --authorization-config=/etc/kubernetes/authorization-config.yaml
    ```

16. **Verify:**
    ```bash
    # Test with kubectl auth can-i
    kubectl auth can-i get pods -n tenant-alpha --as=testuser@example.com
    ```

### Phase 6: Policies

17. **Apply Kyverno policies:**
    ```bash
    kubectl apply -f deploy/kyverno/
    ```

18. **Apply Cilium policies:**
    ```bash
    kubectl apply -f deploy/cilium/
    ```

---

## Bootstrap Strategy

### Initial Cluster Setup (Before Webhook Is Active)

1. Use standard RBAC (`--authorization-mode=Node,RBAC`) during initial cluster setup.
2. Deploy all KubeGate components while RBAC is the only authorizer.
3. Verify webhook health and Keto connectivity.
4. Switch to AuthorizationConfiguration with the webhook.

### First Tenant Onboarding

1. Create tenant namespace with labels.
2. Create Keto relationship tuples.
3. Create groups in Authentik.
4. Assign users to groups.
5. Test with `kubectl auth can-i`.

---

## Break-Glass Access

### Preparation (Before Any Emergency)

1. **Create break-glass kubeconfig** with `system:masters` group credentials:
   ```bash
   # Generate a break-glass client certificate
   openssl genrsa -out breakglass.key 2048
   openssl req -new -key breakglass.key \
     -out breakglass.csr \
     -subj "/CN=breakglass/O=system:masters"
   # Sign with the cluster CA
   openssl x509 -req -in breakglass.csr \
     -CA /etc/kubernetes/pki/ca.crt \
     -CAkey /etc/kubernetes/pki/ca.key \
     -CAcreateserial -out breakglass.pem \
     -days 3650 -sha256
   ```

2. **Store offline** — keep the break-glass kubeconfig in a secure vault (HashiCorp Vault, hardware security module, or physical safe). Never use it for normal operations.

3. **Test annually** — verify the break-glass kubeconfig works by accessing a non-production cluster.

### During an Emergency

1. **Retrieve break-glass kubeconfig** from secure storage.
2. **Access the cluster** using the break-glass kubeconfig.
3. **Diagnose the issue** — check webhook pods, Keto health, PostgreSQL status.
4. **If webhook must be bypassed**, modify the AuthorizationConfiguration:
   ```bash
   # On each control plane node, edit /etc/kubernetes/authorization-config.yaml
   # Remove the webhook authorizer
   # API server will auto-reload
   ```
5. **Fix the root cause**.
6. **Restore the webhook authorizer** in the AuthorizationConfiguration.
7. **Verify** all tenant access works correctly.
8. **File incident report**.

---

## Rollback Strategy

### Rollback from AuthorizationConfiguration to Legacy RBAC

1. On each control plane node:
   ```bash
   # Remove --authorization-config flag
   # Add --authorization-mode=Node,RBAC
   ```
2. Restart API server (or wait for kubelet to restart it if using static pods).
3. The webhook is now bypassed. Standard RBAC is the only authorizer.
4. Tenant isolation relies solely on RBAC until the webhook is re-enabled.

### Rollback Webhook Deployment

```bash
kubectl rollout undo deployment/kubegate-authz -n kubegate-system
```

### Rollback Keto Changes

If Keto relationship tuples are corrupted:
1. Stop the sync service.
2. Restore PostgreSQL from backup (see Disaster Recovery below).
3. Restart Keto pods.
4. Resume sync service.

---

## Avoiding Cluster Lockout

### Critical Rules

1. **Never modify the AuthorizationConfiguration without break-glass access ready.**
2. **Always keep Node and RBAC authorizers in the chain.** Removing Node will break kubelet communication. Removing RBAC will break system service accounts.
3. **Test the webhook on a single control plane node first** before rolling to all nodes.
4. **Ensure the webhook Service has healthy endpoints** before switching the API server.
5. **Set failurePolicy: Deny only after confirming HA** — during initial testing, consider using `failurePolicy: NoOpinion` temporarily.
6. **Keep `system:masters` credentials offline but accessible.**

### Pre-Deployment Checklist

- [ ] Break-glass kubeconfig tested and accessible
- [ ] Webhook has 3+ healthy replicas
- [ ] Keto has 3+ healthy replicas
- [ ] PostgreSQL is healthy with replication
- [ ] TLS certificates are valid for >30 days
- [ ] Monitoring and alerting configured
- [ ] AuthorizationConfiguration syntax validated
- [ ] Webhook kubeconfig syntax validated
- [ ] Test tenant access works through webhook
- [ ] Rollback procedure documented and tested

---

## Multi-Control-Plane Deployment

### Rolling Update Strategy

1. Update one control plane node at a time.
2. Verify API server health after each node update.
3. Wait for the node's API server to stabilize (check kube-apiserver pod logs).
4. Proceed to the next node.

### File Distribution

Ensure these files are identical on all control plane nodes:
- `/etc/kubernetes/authorization-config.yaml`
- `/etc/kubernetes/kubegate-webhook-kubeconfig.yaml`
- `/etc/kubernetes/pki/kubegate-ca.pem`
- `/etc/kubernetes/pki/kubegate-client.pem`
- `/etc/kubernetes/pki/kubegate-client-key.pem`

Use configuration management (Ansible, Puppet, SaltStack) to distribute and verify file consistency.

---

## Certificate Rotation

### Webhook Server Certificate

1. Generate new certificate (or let cert-manager handle it).
2. Update the `kubegate-authz-tls` Secret.
3. The webhook pods will need to be restarted to pick up new certs (unless file-watching is implemented).

### API Server Client Certificate

1. Generate new client certificate signed by the kubegate CA.
2. Distribute to all control plane nodes.
3. API server will pick up the new certificate on next connection.

### Rotation Schedule

| Certificate | Lifetime | Renewal Window |
|------------|----------|----------------|
| KubeGate CA | 10 years | 1 year before expiry |
| Webhook server cert | 1 year | 30 days before expiry |
| API server client cert | 1 year | 30 days before expiry |

---

## Staging Testing

### Recommended Approach

1. **Dedicated staging cluster** with identical configuration.
2. Deploy KubeGate stack to staging first.
3. Create test tenants with test users.
4. Run automated test suite:
   ```bash
   # Test allowed access
   kubectl auth can-i create pods -n tenant-test --as=testdev@example.com

   # Test denied access
   kubectl auth can-i create pods -n tenant-other --as=testdev@example.com

   # Test viewer restrictions
   kubectl auth can-i create pods -n tenant-test --as=testviewer@example.com

   # Test system SA passthrough
   kubectl auth can-i list endpoints -n tenant-test \
     --as=system:serviceaccount:kube-system:coredns
   ```
5. Run load tests to verify webhook performance under pressure.
6. Test failure scenarios (kill webhook pods, Keto pods, PostgreSQL).
7. Test break-glass procedure.

---

## Observability and Audit Logging

### Prometheus Metrics

The webhook exposes metrics at `:9090/metrics`:

| Metric | Type | Description |
|--------|------|-------------|
| `kubegate_authz_requests_total` | Counter | Total requests by decision and scope |
| `kubegate_authz_request_duration_seconds` | Histogram | Request latency |
| `kubegate_keto_requests_total` | Counter | Keto API calls by result |
| `kubegate_keto_request_duration_seconds` | Histogram | Keto call latency |
| `kubegate_cache_hits_total` | Counter | Cache hits/misses |
| `kubegate_cache_size` | Gauge | Current cache entries |

### Alerting Rules

```yaml
groups:
  - name: kubegate
    rules:
      - alert: KubeGateWebhookErrorRate
        expr: rate(kubegate_authz_requests_total{decision="denied"}[5m]) / rate(kubegate_authz_requests_total[5m]) > 0.5
        for: 5m
        annotations:
          summary: "KubeGate webhook deny rate >50%"

      - alert: KubeGateWebhookLatency
        expr: histogram_quantile(0.99, rate(kubegate_authz_request_duration_seconds_bucket[5m])) > 1
        for: 5m
        annotations:
          summary: "KubeGate webhook p99 latency >1s"

      - alert: KubeGateWebhookDown
        expr: up{job="kubegate-authz"} == 0
        for: 1m
        annotations:
          summary: "KubeGate webhook is down"

      - alert: KubeGateKetoLatency
        expr: histogram_quantile(0.99, rate(kubegate_keto_request_duration_seconds_bucket[5m])) > 0.5
        for: 5m
        annotations:
          summary: "Keto p99 latency >500ms"
```

### Structured Audit Logs

The webhook emits structured JSON logs for every authorization decision:

```json
{
  "time": "2025-01-15T10:30:00Z",
  "level": "INFO",
  "msg": "authorization decision",
  "user": "bryce@example.com",
  "namespace": "tenant-alpha",
  "verb": "create",
  "resource": "deployments",
  "decision": "allowed",
  "reason": "keto: bryce@example.com has write on tenant-alpha"
}
```

Ship these logs to your SIEM (Splunk, Elastic, Loki) for audit trail and security analysis.

### Kubernetes Audit Logging

Enable Kubernetes API server audit logging to capture the full request context:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods", "services", "secrets", "configmaps"]
    namespaces: ["tenant-*"]
  - level: Metadata
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["*"]
```

---

## Disaster Recovery

### Keto / PostgreSQL

#### Backup Strategy

1. **Automated daily backups** of PostgreSQL:
   ```bash
   pg_dump -h postgresql -U keto -d keto -F c -f keto-backup-$(date +%Y%m%d).dump
   ```

2. **WAL archiving** for point-in-time recovery (PITR):
   ```
   archive_mode = on
   archive_command = 'cp %p /backup/wal/%f'
   ```

3. **Test restores monthly**.

#### Recovery Procedure

1. **Assess impact** — determine if Keto data is corrupted or just unavailable.
2. **If unavailable** — fix the infrastructure issue (network, pod scheduling, storage).
3. **If corrupted** — restore from backup:
   ```bash
   pg_restore -h postgresql -U keto -d keto -c keto-backup-YYYYMMDD.dump
   ```
4. **Restart Keto pods** to clear any stale connections.
5. **Run reconciliation sync** from Authentik to ensure relationships are current.
6. **Verify** tenant access with test queries.

#### Recovery Time Objective (RTO)

- **Keto unavailable** (pods down): ~2 minutes (Kubernetes restarts pods, webhook denies during downtime)
- **PostgreSQL restore**: ~15-30 minutes depending on dataset size
- **Full reconciliation**: ~5-10 minutes for sync from Authentik
