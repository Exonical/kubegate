# KubeGate Policy Examples

## Tenant Setup

### Tenant Alpha

- **Namespaces**: `tenant-alpha`, `tenant-alpha-ml`, `tenant-alpha-staging`
- **Admin**: `alice@example.com` (group: `oidc:k8s:tenant:alpha:admin`)
- **Developer**: `bryce@example.com` (group: `oidc:k8s:tenant:alpha:developer`)
- **Viewer**: `dave@example.com` (group: `oidc:k8s:tenant:alpha:viewer`)

### Tenant Bravo

- **Namespaces**: `tenant-bravo`, `tenant-bravo-prod`
- **Admin**: `eve@example.com` (group: `oidc:k8s:tenant:bravo:admin`)
- **Developer**: `frank@example.com` (group: `oidc:k8s:tenant:bravo:developer`)

### Platform Admin

- **User**: `platformadmin@example.com` (group: `oidc:k8s:platform:admin`)

---

## Example SubjectAccessReview Requests and Responses

### 1. Tenant Developer Creates a Deployment (Allowed)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "bryce@example.com",
    "groups": ["oidc:k8s:tenant:alpha:developer", "system:authenticated"],
    "resourceAttributes": {
      "namespace": "tenant-alpha",
      "verb": "create",
      "group": "apps",
      "resource": "deployments"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": true,
    "denied": false,
    "reason": "keto: bryce@example.com has write on tenant-alpha"
  }
}
```

### 2. Tenant Developer Accesses Wrong Tenant (Denied)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "bryce@example.com",
    "groups": ["oidc:k8s:tenant:alpha:developer", "system:authenticated"],
    "resourceAttributes": {
      "namespace": "tenant-bravo",
      "verb": "get",
      "resource": "pods"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": false,
    "denied": true,
    "reason": "keto: bryce@example.com lacks read on tenant-bravo"
  }
}
```

### 3. Viewer Attempts to Create a Pod (Denied)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "dave@example.com",
    "groups": ["oidc:k8s:tenant:alpha:viewer", "system:authenticated"],
    "resourceAttributes": {
      "namespace": "tenant-alpha",
      "verb": "create",
      "resource": "pods"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": false,
    "denied": true,
    "reason": "keto: dave@example.com lacks write on tenant-alpha"
  }
}
```

### 4. Viewer Lists Pods (Allowed)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "dave@example.com",
    "groups": ["oidc:k8s:tenant:alpha:viewer", "system:authenticated"],
    "resourceAttributes": {
      "namespace": "tenant-alpha",
      "verb": "list",
      "resource": "pods"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": true,
    "denied": false,
    "reason": "keto: dave@example.com has read on tenant-alpha"
  }
}
```

### 5. Platform Admin Deletes a Pod in Tenant Namespace (Allowed)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "platformadmin@example.com",
    "groups": ["oidc:k8s:platform:admin", "system:authenticated"],
    "resourceAttributes": {
      "namespace": "tenant-alpha",
      "verb": "delete",
      "resource": "pods"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": true,
    "denied": false,
    "reason": "platform admin — allowed for tenant namespace"
  }
}
```

### 6. System Service Account Lists Endpoints (NoOpinion → RBAC)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "system:serviceaccount:kube-system:coredns",
    "groups": ["system:serviceaccounts", "system:serviceaccounts:kube-system"],
    "resourceAttributes": {
      "namespace": "tenant-alpha",
      "verb": "list",
      "resource": "endpoints"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": false,
    "denied": false,
    "reason": "system user — delegating to RBAC"
  }
}
```

### 7. Developer Attempts to Create RoleBinding (Denied — Requires manage)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "bryce@example.com",
    "groups": ["oidc:k8s:tenant:alpha:developer", "system:authenticated"],
    "resourceAttributes": {
      "namespace": "tenant-alpha",
      "verb": "create",
      "group": "rbac.authorization.k8s.io",
      "resource": "rolebindings"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": false,
    "denied": true,
    "reason": "keto: bryce@example.com lacks manage on tenant-alpha"
  }
}
```

### 8. Tenant Admin Creates RoleBinding (Allowed)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "alice@example.com",
    "groups": ["oidc:k8s:tenant:alpha:admin", "system:authenticated"],
    "resourceAttributes": {
      "namespace": "tenant-alpha",
      "verb": "create",
      "group": "rbac.authorization.k8s.io",
      "resource": "rolebindings"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": true,
    "denied": false,
    "reason": "keto: alice@example.com has manage on tenant-alpha"
  }
}
```

### 9. Non-Resource Request (NoOpinion → RBAC)

**Request:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "bryce@example.com",
    "groups": ["oidc:k8s:tenant:alpha:developer", "system:authenticated"],
    "nonResourceAttributes": {
      "path": "/healthz",
      "verb": "get"
    }
  }
}
```

**Response:**
```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": false,
    "denied": false,
    "reason": "non-tenant request — delegating to RBAC"
  }
}
```

---

## kubectl auth can-i Examples

### Developer Checks Own Namespace

```bash
$ kubectl auth can-i create deployments.apps -n tenant-alpha --as=bryce@example.com
yes

$ kubectl auth can-i get pods -n tenant-alpha --as=bryce@example.com
yes

$ kubectl auth can-i delete pods -n tenant-alpha --as=bryce@example.com
yes
```

### Developer Checks Wrong Namespace

```bash
$ kubectl auth can-i get pods -n tenant-bravo --as=bryce@example.com
no - keto: bryce@example.com lacks read on tenant-bravo
```

### Viewer Checks Permissions

```bash
$ kubectl auth can-i get pods -n tenant-alpha --as=dave@example.com
yes

$ kubectl auth can-i list services -n tenant-alpha --as=dave@example.com
yes

$ kubectl auth can-i create pods -n tenant-alpha --as=dave@example.com
no - keto: dave@example.com lacks write on tenant-alpha

$ kubectl auth can-i delete deployments.apps -n tenant-alpha --as=dave@example.com
no - keto: dave@example.com lacks write on tenant-alpha
```

### Admin Checks RBAC Operations

```bash
$ kubectl auth can-i create rolebindings -n tenant-alpha --as=alice@example.com
yes

$ kubectl auth can-i create networkpolicies -n tenant-alpha --as=alice@example.com
yes
```

### Developer Cannot Manage RBAC

```bash
$ kubectl auth can-i create rolebindings -n tenant-alpha --as=bryce@example.com
no - keto: bryce@example.com lacks manage on tenant-alpha

$ kubectl auth can-i delete roles -n tenant-alpha --as=bryce@example.com
no - keto: bryce@example.com lacks manage on tenant-alpha
```

### Platform Admin

```bash
$ kubectl auth can-i '*' '*' -n tenant-alpha --as=platformadmin@example.com
yes

$ kubectl auth can-i delete pods -n tenant-bravo --as=platformadmin@example.com
yes
```

### Cluster-Scoped Resources (Delegated to RBAC)

```bash
# These go through the webhook as NoOpinion → RBAC decides
$ kubectl auth can-i get namespaces --as=bryce@example.com
# Result depends on RBAC configuration

$ kubectl auth can-i get nodes --as=bryce@example.com
# Result depends on RBAC configuration
```

---

## Keto Relationship Tuples for Examples Above

```
# Tenant Alpha groups
Group:oidc-k8s-tenant-alpha-admin#members@User:alice@example.com
Group:oidc-k8s-tenant-alpha-developer#members@User:bryce@example.com
Group:oidc-k8s-tenant-alpha-viewer#members@User:dave@example.com

# Tenant Alpha roles
Tenant:alpha#admins@Group:oidc-k8s-tenant-alpha-admin#members
Tenant:alpha#developers@Group:oidc-k8s-tenant-alpha-developer#members
Tenant:alpha#viewers@Group:oidc-k8s-tenant-alpha-viewer#members

# Tenant Alpha namespaces
KubeNamespace:tenant-alpha#parent_tenant@Tenant:alpha
KubeNamespace:tenant-alpha-ml#parent_tenant@Tenant:alpha
KubeNamespace:tenant-alpha-staging#parent_tenant@Tenant:alpha

# Tenant Bravo groups
Group:oidc-k8s-tenant-bravo-admin#members@User:eve@example.com
Group:oidc-k8s-tenant-bravo-developer#members@User:frank@example.com

# Tenant Bravo roles
Tenant:bravo#admins@Group:oidc-k8s-tenant-bravo-admin#members
Tenant:bravo#developers@Group:oidc-k8s-tenant-bravo-developer#members

# Tenant Bravo namespaces
KubeNamespace:tenant-bravo#parent_tenant@Tenant:bravo
KubeNamespace:tenant-bravo-prod#parent_tenant@Tenant:bravo

# Platform admin
Group:oidc-k8s-platform-admin#members@User:platformadmin@example.com
```
