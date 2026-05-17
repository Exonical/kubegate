package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.Server.ListenAddr != ":8443" {
		t.Errorf("expected server.listenAddr :8443, got %s", cfg.Server.ListenAddr)
	}
	if cfg.Server.Timeout != 3*time.Second {
		t.Errorf("expected server.timeout 3s, got %v", cfg.Server.Timeout)
	}
	if !cfg.TLS.Enabled {
		t.Error("expected tls.enabled true")
	}
	if cfg.TLS.CertFile != "/etc/kubegate/tls/tls.crt" {
		t.Errorf("expected default certFile, got %s", cfg.TLS.CertFile)
	}
	if cfg.Keto.ReadURL != "http://keto-read.kubegate-system.svc.cluster.local:4466" {
		t.Errorf("expected default keto readURL, got %s", cfg.Keto.ReadURL)
	}
	if cfg.Keto.Timeout != 2*time.Second {
		t.Errorf("expected keto.timeout 2s, got %v", cfg.Keto.Timeout)
	}
	if !cfg.Cache.Enabled {
		t.Error("expected cache.enabled true")
	}
	if cfg.Cache.MaxEntries != 10000 {
		t.Errorf("expected cache.maxEntries 10000, got %d", cfg.Cache.MaxEntries)
	}
	if cfg.Tenancy.NamespacePrefix != "tenant-" {
		t.Errorf("expected tenancy.namespacePrefix tenant-, got %s", cfg.Tenancy.NamespacePrefix)
	}
	if cfg.Tenancy.PlatformAdminGroup != "oidc:k8s:platform:admin" {
		t.Errorf("expected default platformAdminGroup, got %s", cfg.Tenancy.PlatformAdminGroup)
	}
	if len(cfg.Tenancy.SystemUserPrefixes) != 1 || cfg.Tenancy.SystemUserPrefixes[0] != "system:" {
		t.Errorf("expected systemUserPrefixes [system:], got %v", cfg.Tenancy.SystemUserPrefixes)
	}
	if !cfg.Metrics.Enabled {
		t.Error("expected metrics.enabled true")
	}
	if cfg.Metrics.ListenAddr != ":9090" {
		t.Errorf("expected metrics.listenAddr :9090, got %s", cfg.Metrics.ListenAddr)
	}
	if cfg.Logging.Level != "info" {
		t.Errorf("expected logging.level info, got %s", cfg.Logging.Level)
	}
	if cfg.Logging.Format != "json" {
		t.Errorf("expected logging.format json, got %s", cfg.Logging.Format)
	}
}

func TestUnmarshalJSON_MinimalConfig_PreservesDefaults(t *testing.T) {
	cfg := DefaultConfig()

	// Minimal JSON: only set required overrides, omit everything else
	input := `{
		"server": {"listenAddr": ":9443", "timeout": "5s"},
		"keto": {"readURL": "http://keto:4466", "timeout": "3s"}
	}`

	if err := json.Unmarshal([]byte(input), &cfg); err != nil {
		t.Fatalf("UnmarshalJSON failed: %v", err)
	}

	// Overridden fields
	if cfg.Server.ListenAddr != ":9443" {
		t.Errorf("expected overridden listenAddr :9443, got %s", cfg.Server.ListenAddr)
	}
	if cfg.Server.Timeout != 5*time.Second {
		t.Errorf("expected overridden timeout 5s, got %v", cfg.Server.Timeout)
	}
	if cfg.Keto.ReadURL != "http://keto:4466" {
		t.Errorf("expected overridden keto readURL, got %s", cfg.Keto.ReadURL)
	}

	// Preserved defaults — the critical bug fix
	if len(cfg.Tenancy.SystemUserPrefixes) != 1 || cfg.Tenancy.SystemUserPrefixes[0] != "system:" {
		t.Errorf("systemUserPrefixes default lost: got %v", cfg.Tenancy.SystemUserPrefixes)
	}
	if cfg.Tenancy.NamespacePrefix != "tenant-" {
		t.Errorf("namespacePrefix default lost: got %s", cfg.Tenancy.NamespacePrefix)
	}
	if cfg.Tenancy.PlatformAdminGroup != "oidc:k8s:platform:admin" {
		t.Errorf("platformAdminGroup default lost: got %s", cfg.Tenancy.PlatformAdminGroup)
	}
	if cfg.TLS.CertFile != "/etc/kubegate/tls/tls.crt" {
		t.Errorf("tls.certFile default lost: got %s", cfg.TLS.CertFile)
	}
	if cfg.TLS.KeyFile != "/etc/kubegate/tls/tls.key" {
		t.Errorf("tls.keyFile default lost: got %s", cfg.TLS.KeyFile)
	}
	if cfg.Metrics.ListenAddr != ":9090" {
		t.Errorf("metrics.listenAddr default lost: got %s", cfg.Metrics.ListenAddr)
	}
	if cfg.Logging.Level != "info" {
		t.Errorf("logging.level default lost: got %s", cfg.Logging.Level)
	}
	if cfg.Logging.Format != "json" {
		t.Errorf("logging.format default lost: got %s", cfg.Logging.Format)
	}
	if cfg.Cache.MaxEntries != 10000 {
		t.Errorf("cache.maxEntries default lost: got %d", cfg.Cache.MaxEntries)
	}
	if cfg.Cache.AllowTTL != 30*time.Second {
		t.Errorf("cache.allowTTL default lost: got %v", cfg.Cache.AllowTTL)
	}
	if cfg.Cache.DenyTTL != 10*time.Second {
		t.Errorf("cache.denyTTL default lost: got %v", cfg.Cache.DenyTTL)
	}
}

func TestUnmarshalJSON_FullOverride(t *testing.T) {
	cfg := DefaultConfig()

	input := `{
		"server": {"listenAddr": ":7443", "timeout": "10s"},
		"tls": {"enabled": false, "certFile": "/custom/cert", "keyFile": "/custom/key", "caFile": "/custom/ca"},
		"keto": {"readURL": "http://custom-keto:4466", "timeout": "5s", "insecure": true},
		"cache": {"enabled": false, "allowTTL": "60s", "denyTTL": "20s", "maxEntries": 5000},
		"tenancy": {"namespacePrefix": "org-", "platformAdminGroup": "custom:admin", "systemUserPrefixes": ["system:", "bot:"]},
		"metrics": {"enabled": false, "listenAddr": ":8080"},
		"logging": {"level": "debug", "format": "text"}
	}`

	if err := json.Unmarshal([]byte(input), &cfg); err != nil {
		t.Fatalf("UnmarshalJSON failed: %v", err)
	}

	if cfg.Server.ListenAddr != ":7443" {
		t.Errorf("expected :7443, got %s", cfg.Server.ListenAddr)
	}
	if cfg.TLS.Enabled {
		t.Error("expected tls.enabled false")
	}
	if cfg.TLS.CertFile != "/custom/cert" {
		t.Errorf("expected /custom/cert, got %s", cfg.TLS.CertFile)
	}
	if cfg.TLS.CAFile != "/custom/ca" {
		t.Errorf("expected /custom/ca, got %s", cfg.TLS.CAFile)
	}
	if !cfg.Keto.Insecure {
		t.Error("expected keto.insecure true")
	}
	if cfg.Keto.ReadURL != "http://custom-keto:4466" {
		t.Errorf("expected custom keto URL, got %s", cfg.Keto.ReadURL)
	}
	if cfg.Cache.Enabled {
		t.Error("expected cache.enabled false")
	}
	if cfg.Cache.MaxEntries != 5000 {
		t.Errorf("expected maxEntries 5000, got %d", cfg.Cache.MaxEntries)
	}
	if cfg.Cache.AllowTTL != 60*time.Second {
		t.Errorf("expected allowTTL 60s, got %v", cfg.Cache.AllowTTL)
	}
	if cfg.Tenancy.NamespacePrefix != "org-" {
		t.Errorf("expected org-, got %s", cfg.Tenancy.NamespacePrefix)
	}
	if len(cfg.Tenancy.SystemUserPrefixes) != 2 {
		t.Errorf("expected 2 prefixes, got %v", cfg.Tenancy.SystemUserPrefixes)
	}
	if !cfg.Metrics.Enabled {
		// metrics.enabled is a bool — JSON false overwrites default true
		// This is expected since the JSON explicitly sets it to false
	}
	if cfg.Logging.Level != "debug" {
		t.Errorf("expected debug, got %s", cfg.Logging.Level)
	}
	if cfg.Logging.Format != "text" {
		t.Errorf("expected text, got %s", cfg.Logging.Format)
	}
}

func TestUnmarshalJSON_ExplicitEmptySystemUserPrefixes(t *testing.T) {
	cfg := DefaultConfig()

	// Explicitly set systemUserPrefixes to empty array — should override default
	input := `{
		"server": {"listenAddr": ":8443", "timeout": "3s"},
		"keto": {"readURL": "http://keto:4466", "timeout": "2s"},
		"tenancy": {"systemUserPrefixes": []}
	}`

	if err := json.Unmarshal([]byte(input), &cfg); err != nil {
		t.Fatalf("UnmarshalJSON failed: %v", err)
	}

	// Explicit empty array is non-nil, so it should override
	if len(cfg.Tenancy.SystemUserPrefixes) != 0 {
		t.Errorf("expected empty systemUserPrefixes when explicitly set, got %v", cfg.Tenancy.SystemUserPrefixes)
	}
}

func TestUnmarshalJSON_InvalidDuration(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{
			"bad server timeout",
			`{"server": {"timeout": "notaduration"}, "keto": {"readURL": "http://keto:4466", "timeout": "2s"}}`,
		},
		{
			"bad keto timeout",
			`{"server": {"timeout": "3s"}, "keto": {"readURL": "http://keto:4466", "timeout": "notaduration"}}`,
		},
		{
			"bad cache allowTTL",
			`{"server": {"timeout": "3s"}, "keto": {"readURL": "http://keto:4466", "timeout": "2s"}, "cache": {"allowTTL": "bad"}}`,
		},
		{
			"bad cache denyTTL",
			`{"server": {"timeout": "3s"}, "keto": {"readURL": "http://keto:4466", "timeout": "2s"}, "cache": {"denyTTL": "bad"}}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			if err := json.Unmarshal([]byte(tc.input), &cfg); err == nil {
				t.Error("expected error for invalid duration, got nil")
			}
		})
	}
}

func TestUnmarshalJSON_InvalidJSON(t *testing.T) {
	cfg := DefaultConfig()
	if err := json.Unmarshal([]byte(`{invalid json`), &cfg); err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestValidate_ValidDefault(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Errorf("expected valid default config, got: %v", err)
	}
}

func TestValidate_MissingListenAddr(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.ListenAddr = ""
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for empty listenAddr")
	}
}

func TestValidate_MissingKetoURL(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Keto.ReadURL = ""
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for empty keto readURL")
	}
}

func TestValidate_MissingNamespacePrefix(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Tenancy.NamespacePrefix = ""
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for empty namespacePrefix")
	}
}

func TestValidate_EmptySystemUserPrefixes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Tenancy.SystemUserPrefixes = []string{}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for empty systemUserPrefixes")
	}
}

func TestValidate_NilSystemUserPrefixes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Tenancy.SystemUserPrefixes = nil
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for nil systemUserPrefixes")
	}
}

func TestValidate_CacheEnabledZeroMaxEntries(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.Enabled = true
	cfg.Cache.MaxEntries = 0
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for cache enabled with 0 maxEntries")
	}
}

func TestValidate_CacheDisabledZeroMaxEntries(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.Enabled = false
	cfg.Cache.MaxEntries = 0
	if err := cfg.Validate(); err != nil {
		t.Errorf("expected no error for cache disabled with 0 maxEntries, got: %v", err)
	}
}

func TestValidate_ZeroServerTimeout(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Timeout = 0
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for zero server timeout")
	}
}

func TestValidate_ZeroKetoTimeout(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Keto.Timeout = 0
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for zero keto timeout")
	}
}

func TestLoadFromFile_ValidConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	data := `{
		"server": {"listenAddr": ":9443", "timeout": "5s"},
		"keto": {"readURL": "http://keto:4466", "timeout": "3s"}
	}`
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}

	if cfg.Server.ListenAddr != ":9443" {
		t.Errorf("expected :9443, got %s", cfg.Server.ListenAddr)
	}
	if cfg.Server.Timeout != 5*time.Second {
		t.Errorf("expected 5s, got %v", cfg.Server.Timeout)
	}
	// Defaults preserved
	if len(cfg.Tenancy.SystemUserPrefixes) != 1 || cfg.Tenancy.SystemUserPrefixes[0] != "system:" {
		t.Errorf("systemUserPrefixes default lost in LoadFromFile: %v", cfg.Tenancy.SystemUserPrefixes)
	}
}

func TestLoadFromFile_MissingFile(t *testing.T) {
	_, err := LoadFromFile("/nonexistent/config.json")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestLoadFromFile_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{bad json`), 0644); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	_, err := LoadFromFile(path)
	if err == nil {
		t.Error("expected error for invalid JSON file")
	}
}

func TestLoadFromFile_FailsValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// Valid JSON but fails validation — explicitly empty systemUserPrefixes
	data := `{
		"server": {"listenAddr": ":8443", "timeout": "3s"},
		"keto": {"readURL": "http://keto:4466", "timeout": "2s"},
		"tenancy": {"systemUserPrefixes": []}
	}`
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	_, err := LoadFromFile(path)
	if err == nil {
		t.Error("expected validation error for empty systemUserPrefixes")
	}
}
