package decision

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"log/slog"

	"github.com/Exonical/kubegate/internal/config"
	"github.com/Exonical/kubegate/internal/keto"
)

// mockKetoServer creates a test HTTP server that simulates the Keto check API.
// The allowFunc determines whether a given check request should be allowed.
func mockKetoServer(allowFunc func(req keto.CheckRequest) bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req keto.CheckRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		allowed := allowFunc(req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(keto.CheckResponse{Allowed: allowed})
	}))
}

func testEngine(ketoURL string) *Engine {
	ketoClient := keto.NewClient(ketoURL, 5*time.Second)
	tenancyConfig := config.TenancyConfig{
		NamespacePrefix:    "tenant-",
		PlatformAdminGroup: "oidc:k8s:platform:admin",
		SystemUserPrefixes: []string{"system:"},
	}
	logger := slog.Default()
	return NewEngine(ketoClient, tenancyConfig, nil, logger)
}

func testEngineWithCache(ketoURL string) *Engine {
	ketoClient := keto.NewClient(ketoURL, 5*time.Second)
	tenancyConfig := config.TenancyConfig{
		NamespacePrefix:    "tenant-",
		PlatformAdminGroup: "oidc:k8s:platform:admin",
		SystemUserPrefixes: []string{"system:"},
	}
	cache := NewDecisionCache(30*time.Second, 10*time.Second, 1000)
	logger := slog.Default()
	return NewEngine(ketoClient, tenancyConfig, cache, logger)
}

// Test: Tenant developer can write to their own namespace
func TestAllowedTenantDeveloper(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		// Allow write on tenant-alpha for the developer group
		if req.Namespace == "KubeNamespace" && req.Object == "tenant-alpha" && req.Relation == "write" {
			if req.SubjectSet != nil && req.SubjectSet.Object == "oidc-k8s-tenant-alpha-developer" {
				return true
			}
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "bryce@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:developer"},
		Namespace: "tenant-alpha",
		Verb:      "create",
		Resource:  "deployments",
		Group:     "apps",
	})

	if !result.Allowed {
		t.Errorf("expected allowed, got denied: %s", result.Reason)
	}
	if result.Denied {
		t.Errorf("expected not denied, got denied: %s", result.Reason)
	}
}

// Test: Tenant developer can read from their own namespace
func TestAllowedTenantDeveloperRead(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		if req.Namespace == "KubeNamespace" && req.Object == "tenant-alpha" && req.Relation == "read" {
			if req.SubjectSet != nil && req.SubjectSet.Object == "oidc-k8s-tenant-alpha-developer" {
				return true
			}
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "bryce@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:developer"},
		Namespace: "tenant-alpha",
		Verb:      "get",
		Resource:  "pods",
	})

	if !result.Allowed {
		t.Errorf("expected allowed, got denied: %s", result.Reason)
	}
}

// Test: User from tenant alpha is denied access to tenant bravo
func TestDeniedWrongTenant(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		// Only allow access to tenant-alpha
		if req.Object == "tenant-alpha" {
			return true
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "bryce@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:developer"},
		Namespace: "tenant-bravo",
		Verb:      "get",
		Resource:  "pods",
	})

	if result.Allowed {
		t.Error("expected denied, got allowed")
	}
	if !result.Denied {
		t.Error("expected explicit deny for tenant namespace")
	}
}

// Test: Viewer cannot write to their tenant namespace
func TestViewerCannotWrite(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		// Viewer has read but not write
		if req.Relation == "read" && req.Object == "tenant-alpha" {
			return true
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "viewer@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:viewer"},
		Namespace: "tenant-alpha",
		Verb:      "create",
		Resource:  "deployments",
		Group:     "apps",
	})

	if result.Allowed {
		t.Error("expected denied, got allowed — viewer should not write")
	}
	if !result.Denied {
		t.Error("expected explicit deny for viewer write attempt")
	}
}

// Test: Viewer CAN read from their tenant namespace
func TestViewerCanRead(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		if req.Namespace == "KubeNamespace" && req.Object == "tenant-alpha" && req.Relation == "read" {
			if req.SubjectSet != nil && req.SubjectSet.Object == "oidc-k8s-tenant-alpha-viewer" {
				return true
			}
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "viewer@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:viewer"},
		Namespace: "tenant-alpha",
		Verb:      "list",
		Resource:  "pods",
	})

	if !result.Allowed {
		t.Errorf("expected allowed, got denied: %s", result.Reason)
	}
}

// Test: Platform admin is allowed access to tenant namespaces
func TestPlatformAdminAllowed(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		// Should not even reach Keto for platform admin
		t.Error("Keto should not be called for platform admin")
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "platformadmin@example.com",
		Groups:    []string{"oidc:k8s:platform:admin"},
		Namespace: "tenant-alpha",
		Verb:      "delete",
		Resource:  "pods",
	})

	if !result.Allowed {
		t.Errorf("expected allowed for platform admin, got denied: %s", result.Reason)
	}
}

// Test: Platform admin is allowed for platform-scoped resources
func TestPlatformAdminPlatformScope(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		t.Error("Keto should not be called for platform admin")
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "platformadmin@example.com",
		Groups:    []string{"oidc:k8s:platform:admin"},
		Namespace: "",
		Verb:      "get",
		Resource:  "nodes",
	})

	if !result.Allowed {
		t.Errorf("expected allowed for platform admin on cluster-scoped resource, got denied: %s", result.Reason)
	}
}

// Test: System service account gets NoOpinion (delegated to RBAC)
func TestSystemServiceAccountBehavior(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		t.Error("Keto should not be called for system users")
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "system:serviceaccount:kube-system:coredns",
		Groups:    []string{"system:serviceaccounts", "system:serviceaccounts:kube-system"},
		Namespace: "tenant-alpha",
		Verb:      "list",
		Resource:  "endpoints",
	})

	if result.Allowed {
		t.Error("expected no-opinion (not explicit allow) for system SA")
	}
	if result.Denied {
		t.Error("expected no-opinion (not deny) for system SA")
	}
}

// Test: system:node users get NoOpinion
func TestSystemNodeBehavior(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		t.Error("Keto should not be called for system:node")
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "system:node:worker-01",
		Groups:    []string{"system:nodes"},
		Namespace: "tenant-alpha",
		Verb:      "get",
		Resource:  "configmaps",
	})

	if result.Allowed || result.Denied {
		t.Error("expected no-opinion for system:node user")
	}
}

// Test: Non-resource requests get NoOpinion
func TestNonResourceRequest(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		t.Error("Keto should not be called for non-resource requests")
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:            "bryce@example.com",
		Groups:          []string{"oidc:k8s:tenant:alpha:developer"},
		NonResourcePath: "/healthz",
		IsNonResource:   true,
	})

	if result.Allowed {
		t.Error("expected no-opinion (not explicit allow) for non-resource request")
	}
	if result.Denied {
		t.Error("expected no-opinion (not deny) for non-resource request")
	}
}

// Test: Cluster-scoped resource (no namespace) gets NoOpinion for regular users
func TestClusterScopedResource(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		t.Error("Keto should not be called for cluster-scoped requests from non-admin users")
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "bryce@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:developer"},
		Namespace: "",
		Verb:      "get",
		Resource:  "namespaces",
	})

	// Cluster-scoped → platform scope → non-platform-admin → NoOpinion → RBAC
	if result.Allowed {
		t.Error("expected no-opinion for cluster-scoped resource by non-admin")
	}
	if result.Denied {
		t.Error("expected no-opinion (not deny) for cluster-scoped resource — should delegate to RBAC")
	}
}

// Test: RBAC-sensitive resources require manage permission
func TestManageResourceRequiresAdmin(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		// Developer has write but not manage
		if req.Relation == "write" {
			return true
		}
		if req.Relation == "manage" {
			return false
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "bryce@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:developer"},
		Namespace: "tenant-alpha",
		Verb:      "create",
		Resource:  "rolebindings",
		Group:     "rbac.authorization.k8s.io",
	})

	if result.Allowed {
		t.Error("expected denied for developer creating rolebindings")
	}
	if !result.Denied {
		t.Error("expected explicit deny for rolebindings by non-admin")
	}
}

// Test: Admin can manage RBAC resources
func TestAdminCanManageRBAC(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		if req.Namespace == "KubeNamespace" && req.Object == "tenant-alpha" && req.Relation == "manage" {
			if req.SubjectSet != nil && req.SubjectSet.Object == "oidc-k8s-tenant-alpha-admin" {
				return true
			}
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "admin@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:admin"},
		Namespace: "tenant-alpha",
		Verb:      "create",
		Resource:  "rolebindings",
		Group:     "rbac.authorization.k8s.io",
	})

	if !result.Allowed {
		t.Errorf("expected allowed for admin managing RBAC: %s", result.Reason)
	}
}

// Test: Direct user permission check (user without group)
func TestDirectUserPermission(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		if req.SubjectID != nil && *req.SubjectID == "User:solo@example.com" {
			if req.Namespace == "KubeNamespace" && req.Object == "tenant-alpha" && req.Relation == "read" {
				return true
			}
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "solo@example.com",
		Groups:    []string{},
		Namespace: "tenant-alpha",
		Verb:      "get",
		Resource:  "pods",
	})

	if !result.Allowed {
		t.Errorf("expected allowed via direct user permission: %s", result.Reason)
	}
}

// Test: Keto error results in deny
func TestKetoErrorDenies(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("internal error"))
	}))
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "bryce@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:developer"},
		Namespace: "tenant-alpha",
		Verb:      "get",
		Resource:  "pods",
	})

	if result.Allowed {
		t.Error("expected deny on Keto error")
	}
	if !result.Denied {
		t.Error("expected explicit deny on Keto error")
	}
}

// Test: Cache hit returns cached result
func TestCacheHit(t *testing.T) {
	callCount := 0
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		callCount++
		return true
	})
	defer server.Close()

	engine := testEngineWithCache(server.URL)

	req := AuthzRequest{
		User:      "bryce@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:developer"},
		Namespace: "tenant-alpha",
		Verb:      "get",
		Resource:  "pods",
	}

	// First call — cache miss, hits Keto
	result1 := engine.Evaluate(context.Background(), req)
	if !result1.Allowed {
		t.Errorf("expected allowed on first call: %s", result1.Reason)
	}

	// Second call — cache hit, should NOT hit Keto
	result2 := engine.Evaluate(context.Background(), req)
	if !result2.Allowed {
		t.Errorf("expected allowed on cached call: %s", result2.Reason)
	}

	// Keto should have been called only for the first request (user check + group check, or just one)
	// The direct user check may fail but group check succeeds, so 2 calls for first request
	if callCount > 2 {
		t.Errorf("expected at most 2 Keto calls (first request only), got %d", callCount)
	}
}

// Test: NormalizeGroupName
func TestNormalizeGroupName(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"oidc:k8s:tenant:alpha:developer", "oidc-k8s-tenant-alpha-developer"},
		{"oidc:k8s:platform:admin", "oidc-k8s-platform-admin"},
		{"", ""},
		{"no-colons", "no-colons"},
	}

	for _, tc := range tests {
		result := NormalizeGroupName(tc.input)
		if result != tc.expected {
			t.Errorf("NormalizeGroupName(%q) = %q, want %q", tc.input, result, tc.expected)
		}
	}
}

// Test: Scope classification
func TestClassifyScope(t *testing.T) {
	engine := testEngine("http://unused")

	tests := []struct {
		name     string
		req      AuthzRequest
		expected RequestScope
	}{
		{
			name:     "system user",
			req:      AuthzRequest{User: "system:serviceaccount:kube-system:default", Namespace: "tenant-alpha"},
			expected: ScopeSystem,
		},
		{
			name:     "system node",
			req:      AuthzRequest{User: "system:node:worker-01", Namespace: "tenant-alpha"},
			expected: ScopeSystem,
		},
		{
			name:     "tenant namespace",
			req:      AuthzRequest{User: "bryce@example.com", Namespace: "tenant-alpha"},
			expected: ScopeTenant,
		},
		{
			name:     "tenant sub-namespace",
			req:      AuthzRequest{User: "bryce@example.com", Namespace: "tenant-alpha-ml"},
			expected: ScopeTenant,
		},
		{
			name:     "cluster-scoped",
			req:      AuthzRequest{User: "bryce@example.com", Namespace: ""},
			expected: ScopePlatform,
		},
		{
			name:     "system namespace",
			req:      AuthzRequest{User: "bryce@example.com", Namespace: "kube-system"},
			expected: ScopePlatform,
		},
		{
			name:     "non-resource",
			req:      AuthzRequest{User: "bryce@example.com", IsNonResource: true, NonResourcePath: "/healthz"},
			expected: ScopePlatform,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scope := engine.classifyScope(tc.req)
			if scope != tc.expected {
				t.Errorf("classifyScope() = %v, want %v", scope, tc.expected)
			}
		})
	}
}

// Test: Verb to permission mapping
func TestMapVerbToPermission(t *testing.T) {
	engine := testEngine("http://unused")

	tests := []struct {
		verb     string
		resource string
		group    string
		expected NormalizedPermission
	}{
		{"get", "pods", "", PermRead},
		{"list", "pods", "", PermRead},
		{"watch", "pods", "", PermRead},
		{"create", "deployments", "apps", PermWrite},
		{"update", "services", "", PermWrite},
		{"patch", "configmaps", "", PermWrite},
		{"delete", "pods", "", PermWrite},
		{"deletecollection", "pods", "", PermWrite},
		{"create", "rolebindings", "rbac.authorization.k8s.io", PermManage},
		{"delete", "roles", "rbac.authorization.k8s.io", PermManage},
		{"update", "networkpolicies", "networking.k8s.io", PermManage},
		{"get", "resourcequotas", "", PermManage},
		{"create", "limitranges", "", PermManage},
		// CRD with same name as built-in should NOT trigger manage
		{"create", "roles", "custom.example.com", PermWrite},
		{"create", "networkpolicies", "custom.example.com", PermWrite},
	}

	for _, tc := range tests {
		t.Run(tc.verb+"_"+tc.resource, func(t *testing.T) {
			req := AuthzRequest{Verb: tc.verb, Resource: tc.resource, Group: tc.group}
			perm := engine.mapVerbToPermission(req)
			if perm != tc.expected {
				t.Errorf("mapVerbToPermission(%s/%s) = %v, want %v", tc.verb, tc.resource, perm, tc.expected)
			}
		})
	}
}

// Test: Delete verb on tenant namespace
func TestDeleteOperation(t *testing.T) {
	server := mockKetoServer(func(req keto.CheckRequest) bool {
		if req.Namespace == "KubeNamespace" && req.Object == "tenant-alpha" && req.Relation == "write" {
			if req.SubjectSet != nil && req.SubjectSet.Object == "oidc-k8s-tenant-alpha-developer" {
				return true
			}
		}
		return false
	})
	defer server.Close()

	engine := testEngine(server.URL)

	result := engine.Evaluate(context.Background(), AuthzRequest{
		User:      "bryce@example.com",
		Groups:    []string{"oidc:k8s:tenant:alpha:developer"},
		Namespace: "tenant-alpha",
		Verb:      "delete",
		Resource:  "pods",
	})

	if !result.Allowed {
		t.Errorf("expected allowed for developer delete: %s", result.Reason)
	}
}
