# Kubernetes API Server Configuration for KubeGate

## Authentik OIDC Configuration

Add these flags to `kube-apiserver` (or the appropriate config in your distribution):

```
--oidc-issuer-url=https://authentik.example.com/application/o/kubernetes/
--oidc-client-id=kubernetes
--oidc-username-claim=email
--oidc-username-prefix=""
--oidc-groups-claim=groups
--oidc-groups-prefix="oidc:"
--oidc-ca-file=/etc/kubernetes/pki/authentik-ca.pem
```

### Notes

- `--oidc-groups-prefix="oidc:"` ensures OIDC groups are distinguishable from system groups. A group `k8s:tenant:alpha:developer` in Authentik becomes `oidc:k8s:tenant:alpha:developer` in Kubernetes.
- `--oidc-username-prefix=""` uses the email claim directly as the Kubernetes username.
- The issuer URL must match the `iss` claim in the token exactly.
- The CA file is needed if Authentik uses a private CA. In air-gapped environments, ensure the CA chain is available on all control plane nodes.
- Do NOT set `--oidc-required-claim` unless you want to restrict which tokens are accepted beyond standard validation.

## AuthorizationConfiguration (v1.32+ Stable)

**Important**: When using `--authorization-config`, do NOT also set `--authorization-mode` or any `--authorization-webhook-*` legacy flags. They are mutually exclusive.

### File: `/etc/kubernetes/authorization-config.yaml`

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  # 1. Node authorizer — handles kubelet requests efficiently
  - type: Node
    name: node

  # 2. KubeGate webhook — tenant namespace authorization via Keto
  - type: Webhook
    name: kubegate-authz
    webhook:
      timeout: 3s
      failurePolicy: Deny
      subjectAccessReviewVersion: v1

      # Only intercept requests targeting tenant namespaces
      matchConditions:
        - expression: >-
            has(request.resourceAttributes) &&
            request.resourceAttributes.namespace.startsWith('tenant-')

      # Cache configuration
      # authorizedTTL: how long to cache Allow decisions
      # unauthorizedTTL: how long to cache Deny decisions
      authorizedTTL: 30s
      unauthorizedTTL: 10s

      connectionInfo:
        type: KubeConfigFile
        kubeConfigFile: /etc/kubernetes/kubegate-webhook-kubeconfig.yaml

  # 3. RBAC — standard Kubernetes RBAC for everything else
  - type: RBAC
    name: rbac
```

### Key Configuration Decisions

| Setting | Value | Rationale |
|---------|-------|-----------|
| `failurePolicy: Deny` | Fail closed | Tenant requests must be denied if webhook is unavailable |
| `timeout: 3s` | 3 seconds | Balances latency vs. reliability; Keto checks should be <100ms |
| `authorizedTTL: 30s` | 30 seconds | Short enough to pick up permission revocations quickly |
| `unauthorizedTTL: 10s` | 10 seconds | Very short so new permissions take effect quickly |
| `subjectAccessReviewVersion: v1` | v1 | Use the stable SAR API |
| `matchConditions` | tenant- prefix | Only intercept tenant namespace requests; system requests skip webhook |

### Apply to API Server

```
--authorization-config=/etc/kubernetes/authorization-config.yaml
```

Ensure this file is mounted or available on every control plane node. The API server watches this file for changes and reloads automatically.

## Webhook KubeConfig

### File: `/etc/kubernetes/kubegate-webhook-kubeconfig.yaml`

```yaml
apiVersion: v1
kind: Config
clusters:
  - name: kubegate-authz
    cluster:
      certificate-authority: /etc/kubernetes/pki/kubegate-ca.pem
      server: https://kubegate-authz.kubegate-system.svc.cluster.local:8443/authorize
users:
  - name: kube-apiserver
    user:
      client-certificate: /etc/kubernetes/pki/kubegate-client.pem
      client-key: /etc/kubernetes/pki/kubegate-client-key.pem
contexts:
  - name: kubegate
    context:
      cluster: kubegate-authz
      user: kube-apiserver
current-context: kubegate
```

### Notes

- The API server uses mTLS to authenticate itself to the webhook. The webhook validates the client certificate.
- `certificate-authority` is the CA that signed the webhook's server certificate.
- `client-certificate` / `client-key` is the API server's client cert for mTLS authentication to the webhook.
- The server URL must be resolvable from the API server. For in-cluster webhooks, use the Service DNS name.
- For external webhooks, use the external FQDN and ensure network connectivity.

## Recommended Authorizer Chain Order

```
Node → KubeGate Webhook → RBAC
```

### Why Not RBAC Before Webhook?

If RBAC is before the webhook, any ClusterRole or RoleBinding that grants access to tenant namespaces would allow requests without going through Keto. For example, if a ClusterRole `edit` is bound cluster-wide, it would allow all users to edit tenant namespaces. By placing the webhook before RBAC:

1. Tenant namespace requests hit the webhook first.
2. The webhook makes an explicit allow/deny decision based on Keto.
3. The API server short-circuits — RBAC is never consulted for tenant requests.
4. Non-tenant requests (system namespaces, cluster-scoped) pass through the webhook via NoOpinion and reach RBAC.

### What About Node Before Webhook?

The Node authorizer handles requests from kubelets (identified by `system:node:*` usernames). These are high-frequency, well-defined, and do not target tenant namespaces in the authorization sense. Placing Node first avoids sending kubelet requests to the webhook.

## CEL Match Conditions

### Tenant Namespace Filter

```yaml
matchConditions:
  - expression: >-
      has(request.resourceAttributes) &&
      request.resourceAttributes.namespace.startsWith('tenant-')
```

This ensures:
- Only namespaced resource requests to `tenant-*` namespaces hit the webhook.
- Cluster-scoped requests (no namespace) skip the webhook.
- Non-resource requests (e.g., `/healthz`, `/api`) skip the webhook.
- System namespace requests (kube-system, default, etc.) skip the webhook.

### Advanced: Exclude System Service Accounts

If needed, you can add additional conditions to skip system service accounts:

```yaml
matchConditions:
  - expression: >-
      has(request.resourceAttributes) &&
      request.resourceAttributes.namespace.startsWith('tenant-') &&
      !request.user.startsWith('system:')
```

However, this is better handled inside the webhook (where you have full context) rather than in CEL (where you have limited logic).

## Failure Policy Recommendations

| Scenario | Policy | Reasoning |
|----------|--------|-----------|
| Webhook unreachable | Deny | Fail closed — tenant resources must not be accessible without authorization check |
| Webhook timeout | Deny | Same as unreachable |
| Webhook returns error | Deny | By Kubernetes spec, errors from webhooks result in deny |
| Webhook returns NoOpinion | Falls through to RBAC | Expected for non-tenant requests |

### Break-Glass Override

In emergencies, a cluster admin can:

1. Temporarily modify the AuthorizationConfiguration to remove the webhook authorizer.
2. Use `system:masters` group credentials (stored offline, never used normally).
3. The API server will reload the config automatically.

```yaml
# Emergency: bypass webhook
authorizers:
  - type: Node
    name: node
  - type: RBAC
    name: rbac
```

**Always restore the webhook authorizer after the emergency.**

## Cache TTL Recommendations

| Decision | TTL | Rationale |
|----------|-----|-----------|
| Authorized (allow) | 30s | Short enough that permission revocations take effect within ~30s |
| Unauthorized (deny) | 10s | New permissions take effect within ~10s |

### Tuning

- **Higher TTL** (60-120s): Reduces webhook load but increases staleness window. Acceptable for stable, low-churn environments.
- **Lower TTL** (5-15s): More responsive to permission changes but increases webhook load. Recommended during initial rollout.
- **Zero TTL** (0s): Every request hits the webhook. Maximum security but highest latency. Not recommended for production.

The webhook also implements its own internal LRU cache. The API server cache and webhook cache operate independently. Set the API server cache TTL equal to or slightly lower than the webhook's internal cache TTL to avoid double-caching stale decisions.

## HA Recommendations

### Control Plane

- Run 3+ control plane nodes, each with the same AuthorizationConfiguration and webhook kubeconfig.
- Distribute control plane nodes across availability zones.
- Ensure the webhook Service has endpoints in multiple zones.

### Webhook Service

- Run 3+ webhook replicas with `topologySpreadConstraints` for zone distribution.
- Set `PodDisruptionBudget` with `minAvailable: 2`.
- Use `readinessProbe` to remove unhealthy pods from the Service.
- Set resource requests and limits appropriately (~100m CPU, ~128Mi memory per replica as baseline).

### Certificate Management

- Use cert-manager with a private CA issuer for webhook certificates.
- Set certificate rotation to 90 days with 30-day renewal window.
- The webhook should watch for certificate file changes and reload TLS config.
- Distribute the CA certificate to all control plane nodes via config management (Ansible, Puppet, etc.).

### Monitoring

- Alert on webhook error rate > 1%.
- Alert on webhook latency p99 > 1s.
- Alert on webhook pod count < 2.
- Alert on certificate expiry < 14 days.
