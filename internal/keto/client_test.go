package keto

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewClient(t *testing.T) {
	c := NewClient("http://keto:4466", 5*time.Second)
	if c.readURL != "http://keto:4466" {
		t.Errorf("expected readURL http://keto:4466, got %s", c.readURL)
	}
	if c.httpClient.Timeout != 5*time.Second {
		t.Errorf("expected timeout 5s, got %v", c.httpClient.Timeout)
	}
}

func TestCheck_Allowed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/relation-tuples/check/openapi" {
			t.Errorf("expected /relation-tuples/check/openapi, got %s", r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected Content-Type application/json, got %s", r.Header.Get("Content-Type"))
		}

		var req CheckRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decoding request: %v", err)
		}
		if req.Namespace != "KubeNamespace" {
			t.Errorf("expected namespace KubeNamespace, got %s", req.Namespace)
		}
		if req.Object != "tenant-alpha" {
			t.Errorf("expected object tenant-alpha, got %s", req.Object)
		}
		if req.Relation != "read" {
			t.Errorf("expected relation read, got %s", req.Relation)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(CheckResponse{Allowed: true})
	}))
	defer server.Close()

	c := NewClient(server.URL, 5*time.Second)
	allowed, err := c.Check(context.Background(), CheckRequest{
		Namespace: "KubeNamespace",
		Object:    "tenant-alpha",
		Relation:  "read",
		SubjectID: strPtr("User:bryce@example.com"),
	})
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if !allowed {
		t.Error("expected allowed=true")
	}
}

func TestCheck_Denied(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(CheckResponse{Allowed: false})
	}))
	defer server.Close()

	c := NewClient(server.URL, 5*time.Second)
	allowed, err := c.Check(context.Background(), CheckRequest{
		Namespace: "KubeNamespace",
		Object:    "tenant-alpha",
		Relation:  "write",
		SubjectID: strPtr("User:unauthorized@example.com"),
	})
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if allowed {
		t.Error("expected allowed=false")
	}
}

func TestCheck_Forbidden(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	c := NewClient(server.URL, 5*time.Second)
	allowed, err := c.Check(context.Background(), CheckRequest{
		Namespace: "KubeNamespace",
		Object:    "tenant-alpha",
		Relation:  "read",
		SubjectID: strPtr("User:bryce@example.com"),
	})
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if allowed {
		t.Error("expected allowed=false for 403")
	}
}

func TestCheck_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("internal error"))
	}))
	defer server.Close()

	c := NewClient(server.URL, 5*time.Second)
	allowed, err := c.Check(context.Background(), CheckRequest{
		Namespace: "KubeNamespace",
		Object:    "tenant-alpha",
		Relation:  "read",
		SubjectID: strPtr("User:bryce@example.com"),
	})
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
	if allowed {
		t.Error("expected allowed=false on error")
	}
}

func TestCheck_InvalidResponseJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{not valid json`))
	}))
	defer server.Close()

	c := NewClient(server.URL, 5*time.Second)
	_, err := c.Check(context.Background(), CheckRequest{
		Namespace: "KubeNamespace",
		Object:    "tenant-alpha",
		Relation:  "read",
		SubjectID: strPtr("User:bryce@example.com"),
	})
	if err == nil {
		t.Fatal("expected error for invalid JSON response")
	}
}

func TestCheck_ConnectionError(t *testing.T) {
	c := NewClient("http://127.0.0.1:1", 1*time.Second)
	_, err := c.Check(context.Background(), CheckRequest{
		Namespace: "KubeNamespace",
		Object:    "tenant-alpha",
		Relation:  "read",
		SubjectID: strPtr("User:bryce@example.com"),
	})
	if err == nil {
		t.Fatal("expected error for connection failure")
	}
}

func TestCheck_ContextCanceled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Second)
	}))
	defer server.Close()

	c := NewClient(server.URL, 10*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	_, err := c.Check(ctx, CheckRequest{
		Namespace: "KubeNamespace",
		Object:    "tenant-alpha",
		Relation:  "read",
		SubjectID: strPtr("User:bryce@example.com"),
	})
	if err == nil {
		t.Fatal("expected error for canceled context")
	}
}

func TestCheckPermission(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req CheckRequest
		json.NewDecoder(r.Body).Decode(&req)

		if req.SubjectID == nil {
			t.Fatal("expected non-nil SubjectID")
		}
		if *req.SubjectID != "User:bryce@example.com" {
			t.Errorf("expected SubjectID User:bryce@example.com, got %s", *req.SubjectID)
		}
		if req.SubjectSet != nil {
			t.Error("expected nil SubjectSet for CheckPermission")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(CheckResponse{Allowed: true})
	}))
	defer server.Close()

	c := NewClient(server.URL, 5*time.Second)
	allowed, err := c.CheckPermission(context.Background(), "KubeNamespace", "tenant-alpha", "read", "User:bryce@example.com")
	if err != nil {
		t.Fatalf("CheckPermission error: %v", err)
	}
	if !allowed {
		t.Error("expected allowed=true")
	}
}

func TestCheckPermissionSubjectSet(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req CheckRequest
		json.NewDecoder(r.Body).Decode(&req)

		if req.SubjectID != nil {
			t.Error("expected nil SubjectID for SubjectSet check")
		}
		if req.SubjectSet == nil {
			t.Fatal("expected non-nil SubjectSet")
		}
		if req.SubjectSet.Namespace != "Group" {
			t.Errorf("expected SubjectSet.Namespace Group, got %s", req.SubjectSet.Namespace)
		}
		if req.SubjectSet.Object != "oidc-k8s-tenant-alpha-developer" {
			t.Errorf("expected SubjectSet.Object oidc-k8s-tenant-alpha-developer, got %s", req.SubjectSet.Object)
		}
		if req.SubjectSet.Relation != "members" {
			t.Errorf("expected SubjectSet.Relation members, got %s", req.SubjectSet.Relation)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(CheckResponse{Allowed: true})
	}))
	defer server.Close()

	c := NewClient(server.URL, 5*time.Second)
	allowed, err := c.CheckPermissionSubjectSet(context.Background(), "KubeNamespace", "tenant-alpha", "write", SubjectSet{
		Namespace: "Group",
		Object:    "oidc-k8s-tenant-alpha-developer",
		Relation:  "members",
	})
	if err != nil {
		t.Fatalf("CheckPermissionSubjectSet error: %v", err)
	}
	if !allowed {
		t.Error("expected allowed=true")
	}
}

func strPtr(s string) *string {
	return &s
}
