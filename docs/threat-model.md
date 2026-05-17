# KubeGate Threat Model

## What This System Protects

### Primary Protections

1. **Tenant Isolation** — Prevents users of tenant A from accessing resources in tenant B's namespaces. Authorization is enforced dynamically through Ory Keto relationship checks, not static RBAC bindings.

2. **Least-Privilege Tenant Access** — Enforces viewer/developer/admin tiers within each tenant. Viewers cannot create or modify resources. Developers cannot perform administrative operations.

3. **Unauthorized Namespace Access** — Users without a Keto relationship to a namespace cannot perform any operations in it, even if they have valid OIDC tokens.

4. **Privilege Escalation via Workload Creation** — Kyverno admission policies prevent tenants from creating privileged pods, hostPath mounts, hostNetwork pods, or pods with unauthorized images — all vectors for node-level compromise.

5. **Network-Level Tenant Isolation** — Cilium network policies prevent cross-tenant network communication at the CNI layer.

6. **Label Spoofing** — Kyverno validates that tenant/enclave labels on workloads match the namespace's assigned labels, preventing users from claiming membership in a different tenant or enclave.

## What This System Does NOT Protect

### Explicitly Out of Scope

1. **Authentication Compromise** — If an attacker compromises Authentik or steals a valid OIDC token, the authorization layer will honor that token. Token theft is an authentication-layer concern.

2. **Keto Data Integrity** — If an attacker gains write access to Keto's relationship store (directly or via its write API), they can grant themselves arbitrary permissions. Keto's write API must be locked to admin-only access.

3. **Container Runtime Escapes** — If a container escapes to the node (e.g., kernel exploit), network and namespace isolation are bypassed. This requires runtime security (Falco, seccomp, AppArmor/SELinux).

4. **Control Plane Compromise** — If an attacker compromises etcd, the API server, or a control plane node, all authorization is moot. This is a cluster infrastructure concern.

5. **Supply Chain Attacks** — Malicious images that pass the registry allowlist are not caught by the authorization layer. Image scanning and signing (Cosign, Notary) are separate concerns.

6. **Insider Threat (Platform Admin)** — Platform admins have cluster-wide access by design. A malicious platform admin can bypass all tenant controls.

## Privilege Escalation Risks

### Workload-Based Escalation

| Vector | Risk | Mitigation |
|--------|------|------------|
| Privileged containers | Container gains root on node | Kyverno denies `privileged: true` |
| hostPath volumes | Read/write node filesystem | Kyverno denies hostPath |
| hostNetwork/hostPID/hostIPC | Access node network stack, processes | Kyverno denies host namespaces |
| Node-affinity + tolerations | Schedule on control plane nodes | Kyverno restricts tolerations |
| Service account token mounting | Use SA to call API server | Kyverno restricts SA usage |
| Ephemeral containers | Debug containers bypass pod spec | Kyverno policies cover ephemeral containers |
| Custom Resource Definitions | Define new API resources | Webhook returns NoOpinion for CRDs → RBAC handles; tenant users should NOT have CRD RBAC |

### RBAC-Based Escalation

| Vector | Risk | Mitigation |
|--------|------|------------|
| Creating RoleBindings | Self-grant roles | Webhook denies RBAC resource mutations for non-admins; alternatively, Kyverno blocks |
| ClusterRoleBindings | Cluster-wide role grants | These are cluster-scoped, webhook delegates to RBAC. Tenant users must not have RBAC to create ClusterRoleBindings |
| Impersonation | Act as another user | Kyverno or RBAC should deny impersonation for tenant users |
| Token request | Create SA tokens | Webhook denies token requests in tenant namespaces unless user is admin |

### Secret/ConfigMap Risks

| Vector | Risk | Mitigation |
|--------|------|------------|
| Reading secrets | Access credentials of co-tenant workloads | Within the same tenant namespace, developers can read secrets. Cross-tenant is blocked by webhook. |
| Creating secrets | Plant credentials for other workloads | Developers can create secrets in their own tenant namespace. Cross-tenant blocked. |
| Mounting secrets from other namespaces | Cross-namespace secret access | Kubernetes prevents cross-namespace secret mounts natively. |

### Volume Risks

| Vector | Risk | Mitigation |
|--------|------|------------|
| hostPath | Node filesystem access | Kyverno denies |
| PersistentVolumeClaims | Access to shared storage | PVCs are namespace-scoped; cross-tenant blocked by webhook |
| CSI inline volumes | Driver-specific escapes | Kyverno restricts allowed CSI drivers |

## Failure Modes

### Webhook Service Failure

| Failure | Impact | Policy |
|---------|--------|--------|
| Webhook pods all down | All tenant namespace requests denied | `failurePolicy: Fail` (fail closed) |
| Webhook timeout (>3s) | Request denied after timeout | Configure `timeout: 3s` in AuthorizationConfiguration |
| Webhook returns malformed response | API server treats as deny | By specification |
| Network partition (apiserver ↔ webhook) | Tenant requests denied | Fail closed; PDB ensures availability |

### Keto Failure

| Failure | Impact | Mitigation |
|---------|--------|------------|
| Keto service down | Webhook cannot check permissions → denies all tenant requests | Keto HA deployment; webhook caches recent decisions |
| Keto database corruption | Incorrect permission checks | PostgreSQL replication, backups, PITR |
| Keto returns errors | Webhook should deny on error | Explicit error handling in decision engine |
| Keto latency spike | Increased authorization latency | Caching layer in webhook, Keto read replicas |

### Caching Risks

| Risk | Description | Mitigation |
|------|-------------|------------|
| Stale allow | User removed from tenant but cache still allows | Short TTL (30-60s for allows), no caching of denials |
| Stale deny | User added to tenant but cache still denies | Short TTL; user retries after TTL |
| Cache poisoning | Attacker forces cache entries | Cache is internal to webhook, not externally addressable |
| Cache exhaustion | Memory exhaustion from large cache | Bounded LRU cache with max size |

**Recommended cache strategy:**
- Allow decisions: cache 30-60 seconds
- Deny decisions: cache 10-15 seconds (or not at all)
- System/platform decisions (NoOpinion): cache 60 seconds
- Max cache entries: 10,000-50,000 depending on cluster size

### Token/Group Staleness from Authentik

| Risk | Description | Mitigation |
|------|-------------|------------|
| Revoked user still has valid token | OIDC tokens are bearer tokens with expiry | Short token lifetimes (5-15 minutes); API server does not check revocation in real-time |
| User removed from group in Authentik but group still in token | Group memberships are embedded at token issuance time | Short token lifetimes; Authentik group sync to Keto should run frequently |
| New group not yet in Keto | User gets new group in Authentik but Keto sync hasn't run | Sync interval < token lifetime; or trigger sync on group change |
| Authentik down | No new tokens can be issued | Existing tokens remain valid until expiry; kubectl credential plugins retry |

## Multi-Control-Plane Considerations

| Consideration | Risk | Mitigation |
|---------------|------|------------|
| Webhook availability across control plane nodes | Each API server instance must reach the webhook | Webhook Service with multiple endpoints, shared across all API server instances |
| AuthorizationConfiguration consistency | Each API server must load the same config | ConfigMap or static file on shared control plane storage; AuthorizationConfiguration supports automatic reload |
| Certificate distribution | mTLS certs must be on all control plane nodes | Use cert-manager or distribute via host-level config management |
| Keto consistency during failover | Read-after-write issues with Keto replicas | Keto should use synchronous replication for permission data; or route all reads to primary |
| Split-brain scenarios | Network partition between control plane nodes | Keto on primary with sync standby; webhook fail-closed ensures safety during partition |

## Attack Scenarios

### Scenario 1: Tenant User Attempts Cross-Tenant Access
- **Attacker**: User `bryce@example.com` with `oidc:k8s:tenant:alpha:developer`
- **Action**: `kubectl get pods -n tenant-bravo`
- **Flow**: API server → Webhook → Keto check: "Can User:bryce@example.com read Namespace:tenant-bravo?"
- **Result**: **Denied** — no relationship exists between the user and tenant-bravo

### Scenario 2: Tenant Viewer Attempts Write
- **Attacker**: User `viewer@example.com` with `oidc:k8s:tenant:alpha:viewer`
- **Action**: `kubectl create deployment -n tenant-alpha ...`
- **Flow**: API server → Webhook → Keto check: "Can User:viewer@example.com write Namespace:tenant-alpha?"
- **Result**: **Denied** — viewers only have `read` permission

### Scenario 3: Webhook Unavailable
- **Situation**: All webhook pods are down
- **Action**: Any request to `tenant-*` namespace
- **Result**: **Denied** — failurePolicy: Fail means the API server denies when it cannot reach the webhook

### Scenario 4: Privilege Escalation via Privileged Pod
- **Attacker**: User `dev@example.com` with `oidc:k8s:tenant:alpha:developer`
- **Action**: `kubectl apply -f privileged-pod.yaml -n tenant-alpha`
- **Flow**: Webhook allows (developer can write to tenant-alpha) → Kyverno intercepts → Denies privileged: true
- **Result**: **Denied at admission** — authorization passed but admission blocked the privileged spec

### Scenario 5: Label Spoofing
- **Attacker**: User `dev@example.com` creates pod with label `tenant: bravo` in namespace `tenant-alpha`
- **Flow**: Webhook allows write to tenant-alpha → Kyverno validates tenant label must match namespace → Denied
- **Result**: **Denied at admission** — label does not match namespace tenant assignment

### Scenario 6: Stale Token After Group Removal
- **Situation**: User removed from `oidc:k8s:tenant:alpha:developer` in Authentik, Keto sync removes relationship, but user still has valid token with old groups
- **Action**: `kubectl get pods -n tenant-alpha`
- **Flow**: API server authenticates user with groups from token → Webhook checks Keto → Keto no longer has relationship
- **Result**: **Denied** — Keto is the source of truth, not the token's group claims. Token groups are used for Keto subject mapping, but the actual check is against Keto's stored relationships.

**Note**: If the webhook checks BOTH user-direct AND group-based Keto relationships, and group relationships are synced from Authentik, then removal from Authentik should propagate to Keto. The token's embedded groups are used to construct the Keto query subjects, but permission is granted only if the Keto tuple exists. If the sync has removed the group membership tuple but the group-to-tenant tuple still exists, the user's group claim in the token would match a group that still has tenant access — but the user is no longer a member of that group in Keto. The webhook must check: User → Group membership (in Keto) → Group → Tenant. This transitive check catches stale token groups.
