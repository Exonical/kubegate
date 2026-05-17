# KubeGate Architecture

## Overview

KubeGate is a dynamic Kubernetes authorization platform that provides relationship-based access control (ReBAC) for multi-tenant clusters. It replaces Kubernetes' legacy file-based ABAC with a webhook authorizer backed by Ory Keto, while using Authentik as the OIDC identity provider.

## Component Diagram

```
                                    ┌─────────────────────────────────────────────────────┐
                                    │              Kubernetes Control Plane                │
                                    │                                                     │
┌──────────┐   OIDC Token          │  ┌──────────────────────────────────────────────┐   │
│          │ ──────────────────────►│  │            kube-apiserver                    │   │
│  kubectl │                        │  │                                              │   │
│  / CI    │◄──────────────────────┤  │  Authentication:                             │   │
│          │   API Response         │  │    └─ OIDC (Authentik)                       │   │
└──────────┘                        │  │                                              │   │
      │                             │  │  Authorization Chain:                        │   │
      │                             │  │    1. Node Authorizer                        │   │
      │ kubeconfig                  │  │    2. Webhook: kubegate-authz ──┐            │   │
      │ + OIDC token                │  │    3. RBAC                      │            │   │
      │                             │  │                                 │            │   │
      ▼                             │  └─────────────────────────────────┼────────────┘   │
┌──────────────┐                    │                                    │                 │
│              │                    │              SubjectAccessReview   │                 │
│   Authentik  │                    │                    (SAR)           │                 │
│   (OIDC IdP) │                    │                                    ▼                 │
│              │                    │  ┌──────────────────────────────────────────────┐   │
│  - Users     │                    │  │         KubeGate Webhook Service             │   │
│  - Groups    │                    │  │         (Go, in-cluster)                     │   │
│  - Tokens    │                    │  │                                              │   │
└──────────────┘                    │  │  1. Parse SAR request                       │   │
                                    │  │  2. Classify scope (tenant/platform/system)  │   │
                                    │  │  3. Map verb → permission (read/write/manage)│   │
                                    │  │  4. Map namespace → Keto object             │   │
                                    │  │  5. Map user/groups → Keto subjects         │   │
                                    │  │  6. Query Ory Keto                          │   │
                                    │  │  7. Return SAR response (allow/deny)        │   │
                                    │  │                                              │   │
                                    │  │  Endpoints:                                 │   │
                                    │  │    POST /authorize  (SAR webhook)            │   │
                                    │  │    GET  /healthz    (liveness)               │   │
                                    │  │    GET  /readyz     (readiness)              │   │
                                    │  │    GET  /metrics    (Prometheus)             │   │
                                    │  └───────────────────────┬──────────────────────┘   │
                                    │                          │                           │
                                    │              Keto Check API                         │
                                    │                          │                           │
                                    │                          ▼                           │
                                    │  ┌──────────────────────────────────────────────┐   │
                                    │  │              Ory Keto                        │   │
                                    │  │         (Relationship Store)                 │   │
                                    │  │                                              │   │
                                    │  │  Objects:                                   │   │
                                    │  │    - User, Group, Tenant, Project, Namespace │   │
                                    │  │    - SharedService                          │   │
                                    │  │                                              │   │
                                    │  │  Relations:                                 │   │
                                    │  │    - members, viewer, developer, admin       │   │
                                    │  │    - parent, consumer                       │   │
                                    │  │                                              │   │
                                    │  │  Permissions:                               │   │
                                    │  │    - read  = viewer + developer + admin      │   │
                                    │  │    - write = developer + admin               │   │
                                    │  │    - manage = admin                          │   │
                                    │  └───────────────────────┬──────────────────────┘   │
                                    │                          │                           │
                                    │                          ▼                           │
                                    │  ┌──────────────────────────────────────────────┐   │
                                    │  │            PostgreSQL                        │   │
                                    │  │        (Keto relationship store)             │   │
                                    │  └──────────────────────────────────────────────┘   │
                                    │                                                     │
                                    │  ┌──────────────────────────────────────────────┐   │
                                    │  │              Kyverno                         │   │
                                    │  │       (Admission Controller)                 │   │
                                    │  │                                              │   │
                                    │  │  Enforces object-body policies:              │   │
                                    │  │    - Tenant label matching                  │   │
                                    │  │    - Enclave label matching                 │   │
                                    │  │    - Privileged container deny              │   │
                                    │  │    - Image registry allowlist               │   │
                                    │  │    - hostPath / hostNetwork deny            │   │
                                    │  │    - ServiceAccount restrictions            │   │
                                    │  │    - GPU entitlement enforcement            │   │
                                    │  └──────────────────────────────────────────────┘   │
                                    │                                                     │
                                    │  ┌──────────────────────────────────────────────┐   │
                                    │  │               Cilium                         │   │
                                    │  │        (CNI + Network Policy)                │   │
                                    │  │                                              │   │
                                    │  │  Enforces:                                  │   │
                                    │  │    - Tenant network isolation                │   │
                                    │  │    - Authz stack network protection          │   │
                                    │  │    - Egress restrictions                    │   │
                                    │  └──────────────────────────────────────────────┘   │
                                    └─────────────────────────────────────────────────────┘
```

## Request Flow

### 1. User Authentication (kubectl → Authentik → API Server)

```
User                    Authentik                  kube-apiserver
 │                         │                            │
 │  1. OIDC Login          │                            │
 │ ───────────────────────►│                            │
 │                         │                            │
 │  2. ID Token            │                            │
 │    (sub, email, groups) │                            │
 │ ◄───────────────────────│                            │
 │                         │                            │
 │  3. kubectl request                                  │
 │    + Bearer ID Token                                 │
 │ ────────────────────────────────────────────────────►│
 │                         │                            │
 │                         │  4. Validate OIDC token    │
 │                         │ ◄──────────────────────────│
 │                         │     (JWKS verification)    │
 │                         │ ──────────────────────────►│
 │                         │                            │
 │                         │  5. Extract:               │
 │                         │     user = email claim     │
 │                         │     groups = groups claim  │
 │                         │                            │
```

### 2. Authorization (API Server → KubeGate Webhook → Keto)

```
kube-apiserver           KubeGate Webhook              Ory Keto
     │                        │                            │
     │  1. Node Authorizer    │                            │
     │  (handle node reqs)    │                            │
     │                        │                            │
     │  2. SubjectAccessReview│                            │
     │     (if CEL matches)   │                            │
     │ ──────────────────────►│                            │
     │                        │                            │
     │                        │  3. Parse SAR:             │
     │                        │     user, groups, verb,    │
     │                        │     resource, namespace    │
     │                        │                            │
     │                        │  4. Classify request       │
     │                        │     → tenant-scoped        │
     │                        │                            │
     │                        │  5. Map verb → permission  │
     │                        │     (e.g. create → write)  │
     │                        │                            │
     │                        │  6. Map namespace → object │
     │                        │     (e.g. Namespace:       │
     │                        │      tenant-alpha)         │
     │                        │                            │
     │                        │  7. Check permission       │
     │                        │ ──────────────────────────►│
     │                        │     "Can User:bryce@...    │
     │                        │      write Namespace:      │
     │                        │      tenant-alpha?"        │
     │                        │                            │
     │                        │  8. Result: allowed=true   │
     │                        │ ◄──────────────────────────│
     │                        │                            │
     │  9. SAR Response       │                            │
     │     allowed: true      │                            │
     │     reason: "..."      │                            │
     │ ◄──────────────────────│                            │
     │                        │                            │
     │  10. (skip RBAC,       │                            │
     │       already decided) │                            │
     │                        │                            │
```

### 3. Admission (API Server → Kyverno)

```
kube-apiserver              Kyverno
     │                        │
     │  1. Authorization      │
     │     passed ✓           │
     │                        │
     │  2. Admission webhook  │
     │ ──────────────────────►│
     │                        │
     │     Validate:          │
     │     - Tenant labels    │
     │     - Enclave labels   │
     │     - No privileged    │
     │     - Approved images  │
     │     - No hostPath      │
     │     - SA restrictions  │
     │                        │
     │  3. Admit/Reject       │
     │ ◄──────────────────────│
     │                        │
```

## Authorizer Chain Design

```
Request ──► Node ──► KubeGate Webhook ──► RBAC ──► Default Deny
             │              │                │
             │              │                │
          Allow/NoOp    Allow/Deny       Allow/Deny
          (node reqs)   (tenant reqs)    (system/platform)
```

### Why This Order?

1. **Node first**: Kubelet requests are high-frequency and well-understood. The Node authorizer handles them efficiently without hitting the webhook.

2. **KubeGate Webhook second**: Tenant namespace requests must be evaluated by the webhook BEFORE RBAC. If RBAC were first, a broad ClusterRole could accidentally allow tenant users to bypass tenant authorization.

3. **RBAC third**: Platform admin roles, system service accounts, and non-tenant requests fall through to RBAC. This keeps standard Kubernetes RBAC functional for infrastructure operators.

### CEL Match Conditions

The webhook only intercepts requests to tenant namespaces (those starting with `tenant-`). All other requests get `NoOpinion` without hitting the webhook at all.

```yaml
matchConditions:
  - name: tenant-namespace-only
    expression: >-
      has(request.resourceAttributes) &&
      request.resourceAttributes.namespace.startsWith('tenant-')
```

## Scope Classification

| Scope | Description | Webhook Behavior |
|-------|-------------|-----------------|
| **Tenant** | Requests to `tenant-*` namespaces for standard workload resources | **Allow or Deny** based on Keto check |
| **Platform** | Cluster-scoped resources, system namespaces, RBAC changes, CRDs | **NoOpinion** — delegate to RBAC |
| **System** | Requests from system:nodes, system:serviceaccounts in kube-system | **NoOpinion** — delegate to Node/RBAC |

## Permission Model

| Kubernetes Verbs | Normalized Permission | Keto Relation |
|-----------------|----------------------|---------------|
| get, list, watch | read | viewer + developer + admin |
| create, update, patch | write | developer + admin |
| delete, deletecollection | write | developer + admin |
| namespace create, RBAC changes, CRDs, webhooks | manage | admin (platform-level) |

## Security Boundaries

```
┌─────────────────────────────────────────────────────┐
│                  Trust Boundary 1                    │
│              (Control Plane Network)                 │
│                                                     │
│  kube-apiserver ◄──mTLS──► KubeGate Webhook         │
│       │                        │                    │
│       │                    mTLS/TLS                  │
│       │                        │                    │
│       │                    Ory Keto                  │
│       │                        │                    │
│       │                    PostgreSQL                │
│                                                     │
├─────────────────────────────────────────────────────┤
│                  Trust Boundary 2                    │
│               (Tenant Data Plane)                    │
│                                                     │
│  tenant-alpha namespace  ◄──Cilium──► tenant-bravo  │
│  (isolated network)          ✗        (isolated)    │
│                                                     │
└─────────────────────────────────────────────────────┘
```

## High Availability

- **KubeGate Webhook**: 3+ replicas across zones, PodDisruptionBudget (minAvailable: 2)
- **Ory Keto**: 3+ replicas with read replicas
- **PostgreSQL**: Primary + sync standby, automated failover
- **Failure Policy**: `Fail` (fail closed) for tenant requests — if webhook is down, tenant requests are denied
- **Cache**: In-webhook LRU cache with configurable TTL to reduce Keto query load
