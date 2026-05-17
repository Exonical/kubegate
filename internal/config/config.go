package config

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Config holds the webhook server configuration.
type Config struct {
	Server   ServerConfig   `json:"server"`
	TLS      TLSConfig      `json:"tls"`
	Keto     KetoConfig     `json:"keto"`
	Cache    CacheConfig    `json:"cache"`
	Tenancy  TenancyConfig  `json:"tenancy"`
	Metrics  MetricsConfig  `json:"metrics"`
	Logging  LoggingConfig  `json:"logging"`
}

type ServerConfig struct {
	ListenAddr string        `json:"listenAddr"`
	Timeout    time.Duration `json:"timeout"`
}

type TLSConfig struct {
	Enabled  bool   `json:"enabled"`
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
	CAFile   string `json:"caFile"`
}

type KetoConfig struct {
	ReadURL  string        `json:"readURL"`
	Timeout  time.Duration `json:"timeout"`
	Insecure bool          `json:"insecure"`
}

type CacheConfig struct {
	Enabled          bool          `json:"enabled"`
	AllowTTL         time.Duration `json:"allowTTL"`
	DenyTTL          time.Duration `json:"denyTTL"`
	MaxEntries       int           `json:"maxEntries"`
}

type TenancyConfig struct {
	NamespacePrefix    string   `json:"namespacePrefix"`
	PlatformAdminGroup string   `json:"platformAdminGroup"`
	SystemUserPrefixes []string `json:"systemUserPrefixes"`
}

type MetricsConfig struct {
	Enabled    bool   `json:"enabled"`
	ListenAddr string `json:"listenAddr"`
}

type LoggingConfig struct {
	Level  string `json:"level"`
	Format string `json:"format"`
}

// serverConfigJSON is the JSON-friendly representation with string durations.
type serverConfigJSON struct {
	ListenAddr string `json:"listenAddr"`
	Timeout    string `json:"timeout"`
}

type ketoConfigJSON struct {
	ReadURL  string `json:"readURL"`
	Timeout  string `json:"timeout"`
	Insecure bool   `json:"insecure"`
}

type cacheConfigJSON struct {
	Enabled    bool   `json:"enabled"`
	AllowTTL   string `json:"allowTTL"`
	DenyTTL    string `json:"denyTTL"`
	MaxEntries int    `json:"maxEntries"`
}

type configJSON struct {
	Server  serverConfigJSON `json:"server"`
	TLS     TLSConfig        `json:"tls"`
	Keto    ketoConfigJSON   `json:"keto"`
	Cache   cacheConfigJSON  `json:"cache"`
	Tenancy TenancyConfig    `json:"tenancy"`
	Metrics MetricsConfig    `json:"metrics"`
	Logging LoggingConfig    `json:"logging"`
}

func (c *Config) UnmarshalJSON(data []byte) error {
	var raw configJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parsing config JSON: %w", err)
	}

	// Merge TLS field-by-field to preserve defaults for omitted fields
	if raw.TLS.CertFile != "" {
		c.TLS.CertFile = raw.TLS.CertFile
	}
	if raw.TLS.KeyFile != "" {
		c.TLS.KeyFile = raw.TLS.KeyFile
	}
	if raw.TLS.CAFile != "" {
		c.TLS.CAFile = raw.TLS.CAFile
	}
	// Enabled is a bool — always take the parsed value since false is intentional
	c.TLS.Enabled = raw.TLS.Enabled

	// Merge Tenancy field-by-field to preserve SystemUserPrefixes default
	if raw.Tenancy.NamespacePrefix != "" {
		c.Tenancy.NamespacePrefix = raw.Tenancy.NamespacePrefix
	}
	if raw.Tenancy.PlatformAdminGroup != "" {
		c.Tenancy.PlatformAdminGroup = raw.Tenancy.PlatformAdminGroup
	}
	if raw.Tenancy.SystemUserPrefixes != nil {
		c.Tenancy.SystemUserPrefixes = raw.Tenancy.SystemUserPrefixes
	}

	// Merge Metrics field-by-field
	c.Metrics.Enabled = raw.Metrics.Enabled
	if raw.Metrics.ListenAddr != "" {
		c.Metrics.ListenAddr = raw.Metrics.ListenAddr
	}

	// Merge Logging field-by-field
	if raw.Logging.Level != "" {
		c.Logging.Level = raw.Logging.Level
	}
	if raw.Logging.Format != "" {
		c.Logging.Format = raw.Logging.Format
	}

	if raw.Server.ListenAddr != "" {
		c.Server.ListenAddr = raw.Server.ListenAddr
	}
	if raw.Server.Timeout != "" {
		d, err := time.ParseDuration(raw.Server.Timeout)
		if err != nil {
			return fmt.Errorf("parsing server.timeout: %w", err)
		}
		c.Server.Timeout = d
	}

	if raw.Keto.ReadURL != "" {
		c.Keto.ReadURL = raw.Keto.ReadURL
	}
	c.Keto.Insecure = raw.Keto.Insecure
	if raw.Keto.Timeout != "" {
		d, err := time.ParseDuration(raw.Keto.Timeout)
		if err != nil {
			return fmt.Errorf("parsing keto.timeout: %w", err)
		}
		c.Keto.Timeout = d
	}

	c.Cache.Enabled = raw.Cache.Enabled
	if raw.Cache.MaxEntries != 0 {
		c.Cache.MaxEntries = raw.Cache.MaxEntries
	}
	if raw.Cache.AllowTTL != "" {
		d, err := time.ParseDuration(raw.Cache.AllowTTL)
		if err != nil {
			return fmt.Errorf("parsing cache.allowTTL: %w", err)
		}
		c.Cache.AllowTTL = d
	}
	if raw.Cache.DenyTTL != "" {
		d, err := time.ParseDuration(raw.Cache.DenyTTL)
		if err != nil {
			return fmt.Errorf("parsing cache.denyTTL: %w", err)
		}
		c.Cache.DenyTTL = d
	}

	return nil
}

// DefaultConfig returns a Config with production-safe defaults.
func DefaultConfig() Config {
	return Config{
		Server: ServerConfig{
			ListenAddr: ":8443",
			Timeout:    3 * time.Second,
		},
		TLS: TLSConfig{
			Enabled:  true,
			CertFile: "/etc/kubegate/tls/tls.crt",
			KeyFile:  "/etc/kubegate/tls/tls.key",
		},
		Keto: KetoConfig{
			ReadURL: "http://keto-read.kubegate-system.svc.cluster.local:4466",
			Timeout: 2 * time.Second,
		},
		Cache: CacheConfig{
			Enabled:    true,
			AllowTTL:   30 * time.Second,
			DenyTTL:    10 * time.Second,
			MaxEntries: 10000,
		},
		Tenancy: TenancyConfig{
			NamespacePrefix:    "tenant-",
			PlatformAdminGroup: "oidc:k8s:platform:admin",
			SystemUserPrefixes: []string{"system:"},
		},
		Metrics: MetricsConfig{
			Enabled:    true,
			ListenAddr: ":9090",
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
	}
}

// LoadFromFile reads and parses a config file, merging with defaults.
func LoadFromFile(path string) (Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("reading config file %s: %w", path, err)
	}

	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parsing config file %s: %w", path, err)
	}

	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("validating config: %w", err)
	}

	return cfg, nil
}

// Validate checks the config for required fields and sane values.
func (c *Config) Validate() error {
	if c.Server.ListenAddr == "" {
		return fmt.Errorf("server.listenAddr is required")
	}
	if c.Keto.ReadURL == "" {
		return fmt.Errorf("keto.readURL is required")
	}
	if c.Tenancy.NamespacePrefix == "" {
		return fmt.Errorf("tenancy.namespacePrefix is required")
	}
	if len(c.Tenancy.SystemUserPrefixes) == 0 {
		return fmt.Errorf("tenancy.systemUserPrefixes must not be empty")
	}
	if c.Cache.Enabled && c.Cache.MaxEntries <= 0 {
		return fmt.Errorf("cache.maxEntries must be positive when cache is enabled")
	}
	if c.Server.Timeout <= 0 {
		return fmt.Errorf("server.timeout must be positive")
	}
	if c.Keto.Timeout <= 0 {
		return fmt.Errorf("keto.timeout must be positive")
	}
	return nil
}
