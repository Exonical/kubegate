# KubeGate Production Hardening

## Fail Closed for Tenant Requests

The AuthorizationConfiguration sets `failurePolicy: Deny` for the webhook authorizer. When the webhook is unreachable or returns an error, all tenant namespace requests are denied. This is the correct behavior for a security-critical authorization system.

```yaml
webhook:
  failurePolicy: Deny
```

The webhook itself also fails closed:
- Keto errors → deny (not no-opinion)
- Malformed requests → deny
- Timeout → deny
- Any unrecognized request → deny for tenant scope

## High Availability

### Webhook

| Component | Replicas | Spread | PDB |
|-----------|----------|--------|-----|
| kubegate-authz | 3+ | Across zones via topologySpreadConstraints | minAvailable: 2 |

The webhook Deployment uses:
- `topologySpreadConstraints` with `maxSkew: 1` on `topology.kubernetes.io/zone`
- `PodDisruptionBudget` with `minAvailable: 2`
- Rolling update strategy with `maxUnavailable: 1`

### Keto

| Component | Replicas | Spread | PDB |
|-----------|----------|--------|-----|
| keto | 3+ | Across zones | minAvailable: 2 |

### PostgreSQL

- Primary with synchronous standby
- Automated failover (Patroni, CrunchyData PGO, or managed service)
- Connection pooling (PgBouncer) recommended for high-traffic clusters

## Secure mTLS Between API Server and Webhook

The API server authenticates to the webhook using mTLS:

1. **Webhook server certificate**: Signed by a private CA. The API server validates this using the `certificate-authority` in the webhook kubeconfig.
2. **API server client certificate**: Presented to the webhook for client authentication. The webhook validates this using the `tls.caFile` configuration.

```yaml
# webhook kubeconfig
clusters:
  - cluster:
      certificate-authority: /etc/kubernetes/pki/kubegate-ca.pem      # validates webhook server
      server: https://kubegate-authz.kubegate-system.svc.cluster.local:8443/authorize
users:
  - user:
      client-certificate: /etc/kubernetes/pki/kubegate-client.pem      # API server identity
      client-key: /etc/kubernetes/pki/kubegate-client-key.pem
```

The webhook TLS config enforces TLS 1.3 minimum:
```go
tlsConfig := &tls.Config{
    MinVersion: tls.VersionTLS13,
}
```

## Secure Webhook-to-Keto Communication

### In-Cluster (Default)

- Keto runs in the same namespace (`kubegate-system`) as the webhook.
- Communication uses Kubernetes Service DNS: `http://keto-read.kubegate-system.svc.cluster.local:4466`
- NetworkPolicy restricts who can reach Keto (only kubegate-authz pods).

### Enhanced Security (Recommended)

- Enable TLS on Keto's read API.
- Use a service mesh (Istio, Linkerd) for automatic mTLS between all pods.
- Use Cilium's transparent encryption for network-level encryption.

## Least-Privilege Service Accounts

### kubegate-authz ServiceAccount

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: kubegate-authz
  namespace: kubegate-system
automountServiceAccountToken: false  # No API server access needed
```

The webhook does NOT need any Kubernetes API access. It only:
- Receives HTTP requests from the API server
- Makes HTTP requests to Keto

### keto ServiceAccount

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: keto
  namespace: kubegate-system
automountServiceAccountToken: false  # Only needs database access
```

## NetworkPolicies / Cilium Policies

### Webhook NetworkPolicy

```
Ingress:
  - API server → port 8443 (authorization webhook)
  - Prometheus → port 9090 (metrics)

Egress:
  - Keto read API → port 4466
  - kube-dns → port 53
```

### Keto NetworkPolicy

```
Ingress:
  - kubegate-authz → port 4466 (read API)
  - Admin services → port 4467 (write API)
  - Prometheus → port 4468 (metrics)

Egress:
  - PostgreSQL → port 5432
  - kube-dns → port 53
```

### Tenant Namespace Isolation (Cilium)

Each tenant namespace gets a default-deny policy that only allows:
- Intra-namespace traffic
- DNS egress to kube-dns
- Explicitly allowed cross-namespace services (via CiliumNetworkPolicy)

## Rate Limiting and Timeouts

### API Server → Webhook

```yaml
webhook:
  timeout: 3s  # Hard timeout for webhook responses
```

### Webhook → Keto

```json
{
  "keto": {
    "timeout": "2s"  // Keto query timeout
  }
}
```

### Webhook HTTP Server

```go
srv := &http.Server{
    ReadTimeout:  10 * time.Second,
    WriteTimeout: 4 * time.Second,   // timeout + 1s buffer
    IdleTimeout:  120 * time.Second,
}
```

### Rate Limiting

The API server itself handles rate limiting of API requests. The webhook does not need its own rate limiter because:
1. It only receives requests from the API server (not arbitrary clients).
2. The API server's priority and fairness (APF) system controls request rates.
3. The webhook's cache reduces the number of Keto queries.

If additional protection is needed, implement a token bucket rate limiter in the webhook for Keto queries.

## Decision Caching Strategy

### Two-Layer Caching

1. **API Server Cache** (AuthorizationConfiguration):
   - `authorizedTTL: 30s` — cache allow decisions for 30 seconds
   - `unauthorizedTTL: 10s` — cache deny decisions for 10 seconds

2. **Webhook Internal Cache** (LRU):
   - `allowTTL: 30s` — cache Keto allow responses
   - `denyTTL: 10s` — cache Keto deny responses
   - `maxEntries: 10000` — bounded cache size

### Cache Key

```
user|namespace|permission
```

Example: `bryce@example.com|tenant-alpha|write`

### Cache Invalidation

- **TTL-based**: Entries expire automatically after their TTL.
- **No explicit invalidation**: Permission changes take effect after cache expiry.
- **Worst-case staleness**: 30 seconds for allow decisions, 10 seconds for deny decisions.
- **For immediate revocation**: Clear the webhook's internal cache via a restart or admin endpoint (not implemented by default — add if needed).

## Audit Event Schema

Every authorization decision is logged as structured JSON:

```json
{
  "time": "2025-01-15T10:30:00.123Z",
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

### Fields

| Field | Description |
|-------|-------------|
| `time` | ISO 8601 timestamp |
| `level` | Log level (INFO for decisions, ERROR for failures) |
| `msg` | Event type |
| `user` | Kubernetes user making the request |
| `namespace` | Target namespace |
| `verb` | Kubernetes verb |
| `resource` | Target resource type |
| `decision` | `allowed`, `denied`, or `noopinion` |
| `reason` | Human-readable explanation |

### Error Events

```json
{
  "time": "2025-01-15T10:30:00.456Z",
  "level": "ERROR",
  "msg": "keto check failed",
  "error": "connection refused",
  "user": "bryce@example.com",
  "namespace": "tenant-alpha"
}
```

## Avoid system:masters Except Break-Glass

The `system:masters` group bypasses ALL authorization — including the webhook. It must only be used for break-glass access.

### Rules

1. **Never use `system:masters` for normal operations.** Not for CI/CD, not for admin tasks, not for monitoring.
2. **Store `system:masters` credentials offline** — hardware security module, physical safe, or sealed vault.
3. **Audit all `system:masters` usage** — alert on any `system:masters` access in production.
4. **Rotate credentials after each use** — if break-glass credentials are used, rotate them immediately after the emergency.

### Alternative for Platform Admins

Platform admins should use their Authentik OIDC identity with the `oidc:k8s:platform:admin` group. This group is recognized by the webhook and grants full access to tenant namespaces while still being auditable.

## Avoid Broad RBAC for Tenant Users

### Principle

Tenant users should have NO cluster-wide RBAC bindings that grant access to tenant namespaces. All tenant access must go through the webhook.

### What to Avoid

```yaml
# DO NOT DO THIS — bypasses the webhook
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: all-users-edit
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: edit
subjects:
  - kind: Group
    name: system:authenticated
```

### What is Acceptable

```yaml
# OK — RBAC for non-tenant resources
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: authenticated-discovery
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: system:discovery
subjects:
  - kind: Group
    name: system:authenticated
```

### RBAC Audit

Periodically audit RBAC bindings to ensure no broad bindings grant tenant namespace access:

```bash
# Find all ClusterRoleBindings
kubectl get clusterrolebindings -o json | jq '
  .items[] |
  select(.roleRef.name == "admin" or .roleRef.name == "edit" or .roleRef.name == "cluster-admin") |
  {name: .metadata.name, role: .roleRef.name, subjects: .subjects}
'
```

## Air-Gapped / High-Security Compatibility

### Container Images

- Pre-pull and mirror all images to an internal registry:
  - `ghcr.io/exonical/kubegate-authz:latest`
  - `oryd/keto:v0.13.0`
  - Kyverno images
- Use image content trust / signatures (Cosign, Notary).
- Pin image digests instead of tags.

### No External Dependencies

- The webhook makes no external network calls — only Keto (in-cluster).
- Keto connects only to PostgreSQL (in-cluster or in-network).
- No telemetry or analytics phone-home.
- All TLS certificates are self-signed via private CA.

### FIPS Compliance

- Use a Go toolchain built with FIPS-compliant crypto (BoringCrypto).
- Ensure TLS 1.3 with approved cipher suites.
- PostgreSQL with FIPS-mode OpenSSL.
