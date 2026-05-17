# Ory Keto Design for KubeGate

## Overview

Ory Keto provides the relationship-based access control (ReBAC) backend for KubeGate. It stores relationships between users, groups, tenants, projects, namespaces, and shared services, and evaluates permission checks at authorization time.

KubeGate uses the Ory Permissions (Keto) check API to answer questions like:
- "Can User:bryce@example.com write Namespace:tenant-alpha?"
- "Can Group:oidc-k8s-tenant-alpha-developer#members write Namespace:tenant-alpha?"

## Namespace Model (OPL)

Ory Keto uses the Ory Permission Language (OPL) to define the namespace model. This is a TypeScript-like DSL.

```typescript
import { Namespace, Context } from "@ory/keto-namespace-types"

class User implements Namespace {}

class Group implements Namespace {
  related: {
    members: User[]
  }
}

class Tenant implements Namespace {
  related: {
    admins: (User | Group)[]
    developers: (User | Group)[]
    viewers: (User | Group)[]
  }

  permits = {
    manage: (ctx: Context): boolean =>
      this.related.admins.includes(ctx.subject),

    write: (ctx: Context): boolean =>
      this.permits.manage(ctx) ||
      this.related.developers.includes(ctx.subject),

    read: (ctx: Context): boolean =>
      this.permits.write(ctx) ||
      this.related.viewers.includes(ctx.subject),
  }
}

class Project implements Namespace {
  related: {
    parent: Tenant[]
    admins: (User | Group)[]
    developers: (User | Group)[]
    viewers: (User | Group)[]
  }

  permits = {
    manage: (ctx: Context): boolean =>
      this.related.admins.includes(ctx.subject) ||
      this.related.parent.traverse((t) => t.permits.manage(ctx)),

    write: (ctx: Context): boolean =>
      this.permits.manage(ctx) ||
      this.related.developers.includes(ctx.subject) ||
      this.related.parent.traverse((t) => t.permits.write(ctx)),

    read: (ctx: Context): boolean =>
      this.permits.write(ctx) ||
      this.related.viewers.includes(ctx.subject) ||
      this.related.parent.traverse((t) => t.permits.read(ctx)),
  }
}

class KubeNamespace implements Namespace {
  related: {
    parent_tenant: Tenant[]
    parent_project: Project[]
    admins: (User | Group)[]
    developers: (User | Group)[]
    viewers: (User | Group)[]
  }

  permits = {
    manage: (ctx: Context): boolean =>
      this.related.admins.includes(ctx.subject) ||
      this.related.parent_tenant.traverse((t) => t.permits.manage(ctx)) ||
      this.related.parent_project.traverse((p) => p.permits.manage(ctx)),

    write: (ctx: Context): boolean =>
      this.permits.manage(ctx) ||
      this.related.developers.includes(ctx.subject) ||
      this.related.parent_tenant.traverse((t) => t.permits.write(ctx)) ||
      this.related.parent_project.traverse((p) => p.permits.write(ctx)),

    read: (ctx: Context): boolean =>
      this.permits.write(ctx) ||
      this.related.viewers.includes(ctx.subject) ||
      this.related.parent_tenant.traverse((t) => t.permits.read(ctx)) ||
      this.related.parent_project.traverse((p) => p.permits.read(ctx)),
  }
}

class SharedService implements Namespace {
  related: {
    owners: (User | Group)[]
    consumers: (Tenant | Project | KubeNamespace)[]
  }

  permits = {
    manage: (ctx: Context): boolean =>
      this.related.owners.includes(ctx.subject),

    read: (ctx: Context): boolean =>
      this.permits.manage(ctx) ||
      this.related.consumers.traverse((c) => c.permits.read(ctx)),
  }
}
```

## Relationship Tuple Examples

### Tenant Alpha Setup

```
// Group membership
Group:oidc-k8s-tenant-alpha-admin#members@User:alice@example.com
Group:oidc-k8s-tenant-alpha-developer#members@User:bryce@example.com
Group:oidc-k8s-tenant-alpha-developer#members@User:carol@example.com
Group:oidc-k8s-tenant-alpha-viewer#members@User:dave@example.com

// Tenant roles via groups
Tenant:alpha#admins@Group:oidc-k8s-tenant-alpha-admin#members
Tenant:alpha#developers@Group:oidc-k8s-tenant-alpha-developer#members
Tenant:alpha#viewers@Group:oidc-k8s-tenant-alpha-viewer#members

// Namespace hierarchy
KubeNamespace:tenant-alpha#parent_tenant@Tenant:alpha
KubeNamespace:tenant-alpha-ml#parent_tenant@Tenant:alpha
KubeNamespace:tenant-alpha-staging#parent_tenant@Tenant:alpha

// Project-level hierarchy (optional granularity)
Project:alpha-ml#parent@Tenant:alpha
KubeNamespace:tenant-alpha-ml#parent_project@Project:alpha-ml
```

### Tenant Bravo Setup

```
// Group membership
Group:oidc-k8s-tenant-bravo-admin#members@User:eve@example.com
Group:oidc-k8s-tenant-bravo-developer#members@User:frank@example.com

// Tenant roles
Tenant:bravo#admins@Group:oidc-k8s-tenant-bravo-admin#members
Tenant:bravo#developers@Group:oidc-k8s-tenant-bravo-developer#members

// Namespace hierarchy
KubeNamespace:tenant-bravo#parent_tenant@Tenant:bravo
KubeNamespace:tenant-bravo-prod#parent_tenant@Tenant:bravo
```

### Platform Admin Setup

```
// Platform admin — direct user grant on all tenants they manage
// Option 1: Direct admin on each tenant
Tenant:alpha#admins@User:platformadmin@example.com
Tenant:bravo#admins@User:platformadmin@example.com

// Option 2: Platform admin group with admin on all tenants
Group:oidc-k8s-platform-admin#members@User:platformadmin@example.com
Tenant:alpha#admins@Group:oidc-k8s-platform-admin#members
Tenant:bravo#admins@Group:oidc-k8s-platform-admin#members
```

### Shared Service Setup

```
// Monitoring namespace shared with alpha and bravo
SharedService:monitoring#owners@Group:oidc-k8s-platform-admin#members
SharedService:monitoring#consumers@Tenant:alpha
SharedService:monitoring#consumers@Tenant:bravo
```

## Permission Mapping

### Kubernetes Verbs → Keto Permissions

| Kubernetes Verb(s) | Keto Permission | Who Can |
|--------------------|-----------------| --------|
| get, list, watch | read | viewer, developer, admin |
| create, update, patch | write | developer, admin |
| delete, deletecollection | write | developer, admin |
| bind, escalate (RBAC) | manage | admin only |

### Special Resource Handling

| Resource Type | Keto Permission | Rationale |
|--------------|-----------------|-----------|
| pods, deployments, services, configmaps, secrets | Standard mapping | Core workload resources |
| roles, rolebindings | manage | RBAC manipulation requires admin |
| serviceaccounts | write | Creating SAs is a write operation |
| persistentvolumeclaims | write | Storage provisioning |
| networkpolicies | manage | Network policy changes require admin |
| resourcequotas, limitranges | manage | Resource quota changes require admin |

## Tenant Onboarding Flow

### 1. Create Tenant in Keto

```bash
# Create tenant
ory create relation-tuple --namespace Tenant --object alpha \
  --relation admins --subject-set "Group:oidc-k8s-tenant-alpha-admin#members"

ory create relation-tuple --namespace Tenant --object alpha \
  --relation developers --subject-set "Group:oidc-k8s-tenant-alpha-developer#members"

ory create relation-tuple --namespace Tenant --object alpha \
  --relation viewers --subject-set "Group:oidc-k8s-tenant-alpha-viewer#members"
```

### 2. Create Kubernetes Namespace

```bash
kubectl create namespace tenant-alpha
kubectl label namespace tenant-alpha \
  kubegate.io/tenant=alpha \
  kubegate.io/enclave=pl3 \
  kubegate.io/managed=true
```

### 3. Register Namespace in Keto

```bash
ory create relation-tuple --namespace KubeNamespace --object tenant-alpha \
  --relation parent_tenant --subject-id "Tenant:alpha"
```

### 4. Create Groups in Authentik

Create groups matching the convention:
- `k8s:tenant:alpha:admin`
- `k8s:tenant:alpha:developer`
- `k8s:tenant:alpha:viewer`

These become `oidc:k8s:tenant:alpha:admin` etc. after the OIDC groups prefix.

### 5. Assign Users in Authentik

Add users to the appropriate groups in Authentik's admin interface or API.

## User/Group Onboarding Flow

### Adding a New User to an Existing Tenant

1. **Authentik**: Add user to the appropriate group (e.g., `k8s:tenant:alpha:developer`).
2. **Keto**: If using direct user tuples, also add:
   ```
   Group:oidc-k8s-tenant-alpha-developer#members@User:newuser@example.com
   ```
   If using group-based tuples only, the Authentik group membership is sufficient as long as the group→tenant tuple exists.

### Promoting a User

1. **Authentik**: Move user from `k8s:tenant:alpha:viewer` to `k8s:tenant:alpha:developer`.
2. **Keto**: Update the group membership tuple:
   ```
   // Remove old
   DELETE Group:oidc-k8s-tenant-alpha-viewer#members@User:user@example.com
   // Add new
   Group:oidc-k8s-tenant-alpha-developer#members@User:user@example.com
   ```

## Authentik → Keto Group Sync

### Strategy

A synchronization process must keep Authentik group memberships in sync with Keto relationship tuples. Options:

#### Option A: Event-Driven Sync (Preferred)

1. Authentik emits webhooks on group membership changes.
2. A sync service receives these webhooks.
3. The sync service creates/deletes Keto relationship tuples.

```
Authentik ──webhook──► Sync Service ──write API──► Ory Keto
```

#### Option B: Periodic Reconciliation

1. A CronJob runs every 1-5 minutes.
2. It fetches all OIDC groups from Authentik's API.
3. It compares with Keto's current tuples.
4. It creates/deletes tuples to reconcile.

```
CronJob ──API──► Authentik
   │
   └──write API──► Ory Keto
```

#### Option C: Hybrid (Recommended)

- Use event-driven sync for real-time updates.
- Run periodic reconciliation as a safety net (every 15 minutes).
- Log discrepancies for alerting.

### Sync Service Implementation

```go
// Pseudocode for sync service
func syncGroupMembership(group string, members []string) {
    ketoMembers := keto.GetRelationTuples("Group", group, "members")
    
    // Add new members
    for _, m := range members {
        if !ketoMembers.Contains(m) {
            keto.CreateRelationTuple("Group", group, "members", m)
        }
    }
    
    // Remove stale members
    for _, km := range ketoMembers {
        if !members.Contains(km) {
            keto.DeleteRelationTuple("Group", group, "members", km)
        }
    }
}
```

## Representing Projects, Namespaces, Tenants, and Shared Services

### Hierarchy

```
Tenant (alpha)
├── Project (alpha-ml)
│   └── KubeNamespace (tenant-alpha-ml)
├── KubeNamespace (tenant-alpha)  [direct child of tenant]
└── KubeNamespace (tenant-alpha-staging)  [direct child of tenant]
```

### Permission Inheritance

```
Tenant:alpha (admin: alice)
    ↓ inherits
  Project:alpha-ml (developer: carol)
    ↓ inherits
  KubeNamespace:tenant-alpha-ml
    → alice can manage (inherited from tenant admin)
    → carol can write (inherited from project developer)
```

### When to Use Projects vs. Direct Namespace Parenting

- **Direct parenting** (`KubeNamespace → Tenant`): Simple setups where all namespaces inherit the same tenant permissions.
- **Project parenting** (`KubeNamespace → Project → Tenant`): When a subset of namespaces needs different access than the tenant default (e.g., ML workloads with restricted access).

## Platform Admin Handling

### Option 1: Keto-Based Platform Admin

Platform admins are modeled as admins on all tenants:

```
Tenant:alpha#admins@Group:oidc-k8s-platform-admin#members
Tenant:bravo#admins@Group:oidc-k8s-platform-admin#members
```

The webhook checks Keto, and the platform admin is allowed to manage all tenant namespaces.

### Option 2: Webhook-Level Bypass

The webhook recognizes the `oidc:k8s:platform:admin` group and returns `Allow` without querying Keto:

```go
if hasGroup(groups, "oidc:k8s:platform:admin") {
    return allowed("platform admin bypass")
}
```

**Recommendation**: Use Option 2 for simplicity and reliability (platform admin access should not depend on Keto availability), but log every platform admin action for audit.

### Option 3: Hybrid

- Use webhook bypass for emergency access.
- Use Keto relationships for fine-grained platform admin scoping (e.g., some platform admins only manage certain tenants).

## Keto API Usage

### Check Permission (Read API)

```
POST /relation-tuples/check
{
  "namespace": "KubeNamespace",
  "object": "tenant-alpha",
  "relation": "write",
  "subject_id": "User:bryce@example.com"
}
```

Response:
```json
{
  "allowed": true
}
```

### Create Relationship (Write API)

```
PUT /admin/relation-tuples
{
  "namespace": "KubeNamespace",
  "object": "tenant-alpha",
  "relation": "parent_tenant",
  "subject_set": {
    "namespace": "Tenant",
    "object": "alpha",
    "relation": ""
  }
}
```

### List Relationships (Read API)

```
GET /relation-tuples?namespace=Tenant&object=alpha
```

## Keto Deployment

See `deploy/keto/` for Kubernetes manifests. Key requirements:

- PostgreSQL backend (not in-memory) for production
- 3+ replicas for HA
- Read and write API separated (different ports/services)
- Write API accessible only to admin services (sync service, onboarding automation)
- Read API accessible to KubeGate webhook
- NetworkPolicy restricting access to Keto pods
