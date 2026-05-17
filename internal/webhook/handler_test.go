package webhook

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Exonical/kubegate/internal/config"
	"github.com/Exonical/kubegate/internal/decision"
	"github.com/Exonical/kubegate/internal/keto"

	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func setupTestHandler(ketoURL string) *Handler {
	ketoClient := keto.NewClient(ketoURL, 5*time.Second)
	tenancyConfig := config.TenancyConfig{
		NamespacePrefix:    "tenant-",
		PlatformAdminGroup: "oidc:k8s:platform:admin",
		SystemUserPrefixes: []string{"system:"},
	}
	logger := slog.Default()
	engine := decision.NewEngine(ketoClient, tenancyConfig, nil, logger)
	return NewHandler(engine, logger)
}

func buildSAR(user string, groups []string, namespace, verb, resource, apiGroup string) authorizationv1.SubjectAccessReview {
	return authorizationv1.SubjectAccessReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "authorization.k8s.io/v1",
			Kind:       "SubjectAccessReview",
		},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   user,
			Groups: groups,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: namespace,
				Verb:      verb,
				Resource:  resource,
				Group:     apiGroup,
			},
		},
	}
}

func buildNonResourceSAR(user string, groups []string, path, verb string) authorizationv1.SubjectAccessReview {
	return authorizationv1.SubjectAccessReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "authorization.k8s.io/v1",
			Kind:       "SubjectAccessReview",
		},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   user,
			Groups: groups,
			NonResourceAttributes: &authorizationv1.NonResourceAttributes{
				Path: path,
				Verb: verb,
			},
		},
	}
}

func doSARRequest(t *testing.T, handler *Handler, sar authorizationv1.SubjectAccessReview) authorizationv1.SubjectAccessReview {
	t.Helper()

	body, err := json.Marshal(sar)
	if err != nil {
		t.Fatalf("failed to marshal SAR: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/authorize", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	var resp authorizationv1.SubjectAccessReview
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	return resp
}

func TestHandlerAllowedTenantDeveloper(t *testing.T) {
	ketoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req keto.CheckRequest
		json.NewDecoder(r.Body).Decode(&req)
		allowed := req.Namespace == "KubeNamespace" && req.Object == "tenant-alpha" && req.Relation == "write" &&
			req.SubjectSet != nil && req.SubjectSet.Object == "oidc-k8s-tenant-alpha-developer"
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(keto.CheckResponse{Allowed: allowed})
	}))
	defer ketoServer.Close()

	handler := setupTestHandler(ketoServer.URL)
	sar := buildSAR("bryce@example.com", []string{"oidc:k8s:tenant:alpha:developer"}, "tenant-alpha", "create", "deployments", "apps")

	resp := doSARRequest(t, handler, sar)

	if !resp.Status.Allowed {
		t.Errorf("expected allowed, got denied: %s", resp.Status.Reason)
	}
}

func TestHandlerDeniedWrongTenant(t *testing.T) {
	ketoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(keto.CheckResponse{Allowed: false})
	}))
	defer ketoServer.Close()

	handler := setupTestHandler(ketoServer.URL)
	sar := buildSAR("bryce@example.com", []string{"oidc:k8s:tenant:alpha:developer"}, "tenant-bravo", "get", "pods", "")

	resp := doSARRequest(t, handler, sar)

	if resp.Status.Allowed {
		t.Error("expected denied for wrong tenant")
	}
	if !resp.Status.Denied {
		t.Error("expected explicit deny for wrong tenant")
	}
}

func TestHandlerMethodNotAllowed(t *testing.T) {
	handler := setupTestHandler("http://unused")

	req := httptest.NewRequest(http.MethodGet, "/authorize", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", w.Code)
	}
}

func TestHandlerInvalidJSON(t *testing.T) {
	handler := setupTestHandler("http://unused")

	req := httptest.NewRequest(http.MethodPost, "/authorize", bytes.NewReader([]byte("invalid json")))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 (with deny status), got %d", w.Code)
	}

	var resp authorizationv1.SubjectAccessReview
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Status.Allowed {
		t.Error("expected denied for invalid JSON")
	}
}

func TestHandlerNonResourceRequest(t *testing.T) {
	handler := setupTestHandler("http://unused")
	sar := buildNonResourceSAR("bryce@example.com", []string{"oidc:k8s:tenant:alpha:developer"}, "/healthz", "get")

	resp := doSARRequest(t, handler, sar)

	if resp.Status.Allowed {
		t.Error("expected no-opinion (not allowed) for non-resource request")
	}
	if resp.Status.Denied {
		t.Error("expected no-opinion (not denied) for non-resource request")
	}
}

func TestHandlerSystemServiceAccount(t *testing.T) {
	handler := setupTestHandler("http://unused")
	sar := buildSAR("system:serviceaccount:kube-system:coredns", []string{"system:serviceaccounts"}, "tenant-alpha", "list", "endpoints", "")

	resp := doSARRequest(t, handler, sar)

	if resp.Status.Allowed {
		t.Error("expected no-opinion (not allowed) for system SA")
	}
	if resp.Status.Denied {
		t.Error("expected no-opinion (not denied) for system SA")
	}
}

func TestHandlerResponseFormat(t *testing.T) {
	ketoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(keto.CheckResponse{Allowed: true})
	}))
	defer ketoServer.Close()

	handler := setupTestHandler(ketoServer.URL)
	sar := buildSAR("bryce@example.com", []string{"oidc:k8s:tenant:alpha:developer"}, "tenant-alpha", "get", "pods", "")

	body, _ := json.Marshal(sar)
	req := httptest.NewRequest(http.MethodPost, "/authorize", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	// Verify response is valid JSON with correct structure
	var resp authorizationv1.SubjectAccessReview
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}

	if resp.APIVersion != "authorization.k8s.io/v1" {
		t.Errorf("expected apiVersion authorization.k8s.io/v1, got %s", resp.APIVersion)
	}
	if resp.Kind != "SubjectAccessReview" {
		t.Errorf("expected kind SubjectAccessReview, got %s", resp.Kind)
	}
	if resp.Status.Reason == "" {
		t.Error("expected non-empty reason in response")
	}
}
