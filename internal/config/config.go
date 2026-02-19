package config

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config holds the full configuration for the image scanner executor.
type Config struct {
	Scanner         ScannerConfig         `yaml:"scanner"`
	ScannerPolicies []ScannerPolicy       `yaml:"scanner_policies"`
	Registries      []RegistryConfig      `yaml:"registries"`
	Scanning        ScanningConfig        `yaml:"scanning"`
	VersionFinding  VersionFindingConfig  `yaml:"version_finding"`
}

// ScannerConfig holds scanner-specific configuration.
type ScannerConfig struct {
	Default string       `yaml:"default"`
	Grype  GrypeConfig   `yaml:"grype"`
	Trivy  TrivyConfig   `yaml:"trivy"`
	Xray   XrayConfig    `yaml:"xray"`
}

// GrypeConfig holds Grype scanner configuration.
type GrypeConfig struct {
	Enabled        bool   `yaml:"enabled"`
	DBPath         string `yaml:"db_path"`
	UpdateInterval string `yaml:"update_interval"`
	UpdateOnStartup bool  `yaml:"update_on_startup"`
	CacheResults   bool  `yaml:"cache_results"`
	CacheTTL       string `yaml:"cache_ttl"`
}

// TrivyConfig holds Trivy scanner configuration.
type TrivyConfig struct {
	Enabled        bool   `yaml:"enabled"`
	DBPath         string `yaml:"db_path"`
	UpdateInterval string `yaml:"update_interval"`
}

// XrayConfig holds JFrog Xray configuration.
type XrayConfig struct {
	Enabled     bool              `yaml:"enabled"`
	URL         string            `yaml:"url"`
	Credentials CredentialsConfig `yaml:"credentials"`
}

// CredentialsConfig holds credential reference (secret or env var).
type CredentialsConfig struct {
	SecretRef *SecretRef `yaml:"secret_ref"`
	EnvVar    string     `yaml:"env_var"`
}

// SecretRef references a Kubernetes secret.
type SecretRef struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
	Key       string `yaml:"key"`
}

// ScannerPolicy maps an image pattern to a scanner.
type ScannerPolicy struct {
	Pattern string `yaml:"pattern"`
	Scanner string `yaml:"scanner"`
}

// RegistryConfig holds registry configuration for tag listing.
type RegistryConfig struct {
	Name        string            `yaml:"name"`
	URL         string            `yaml:"url"`
	Credentials CredentialsConfig `yaml:"credentials"`
}

// ScanningConfig holds scanning behavior configuration.
type ScanningConfig struct {
	ParallelScans   int  `yaml:"parallel_scans"`
	TimeoutSeconds  int  `yaml:"timeout_seconds"`
	RetryOnFailure  bool `yaml:"retry_on_failure"`
	MaxRetries      int  `yaml:"max_retries"`
}

// VersionFindingConfig holds version finding configuration.
type VersionFindingConfig struct {
	MaxVersionsToCheck int    `yaml:"max_versions_to_check"`
	DefaultConstraint string `yaml:"default_constraint"`
}

// Load reads configuration from file and applies environment variable overrides.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				return nil, fmt.Errorf("read config: %w", err)
			}
		} else {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse config: %w", err)
			}
		}
	}
	ApplyEnvOverrides(cfg)
	return cfg, nil
}

// Default returns default configuration.
func Default() *Config {
	return &Config{
		Scanner: ScannerConfig{
			Default: "grype",
			Grype: GrypeConfig{
				Enabled:         true,
				DBPath:          "/var/lib/grype/db",
				UpdateInterval:  "24h",
				UpdateOnStartup: false,
				CacheResults:   true,
				CacheTTL:        "1h",
			},
			Trivy: TrivyConfig{
				Enabled: false,
				DBPath:  "/var/lib/trivy/db",
			},
			Xray: XrayConfig{
				Enabled: false,
			},
		},
		Scanning: ScanningConfig{
			ParallelScans:  5,
			TimeoutSeconds: 300,
			RetryOnFailure: true,
			MaxRetries:     3,
		},
		VersionFinding: VersionFindingConfig{
			MaxVersionsToCheck: 10,
			DefaultConstraint:  "~MAJOR.MINOR",
		},
	}
}

// ApplyEnvOverrides applies environment variable overrides to config.
func ApplyEnvOverrides(cfg *Config) {
	if v := os.Getenv("SCANNER_DEFAULT"); v != "" {
		cfg.Scanner.Default = v
	}
	if v := os.Getenv("GRYPE_ENABLED"); v != "" {
		cfg.Scanner.Grype.Enabled = v == "true" || v == "1"
	}
	if v := os.Getenv("GRYPE_DB_PATH"); v != "" {
		cfg.Scanner.Grype.DBPath = v
	}
	if v := os.Getenv("TRIVY_ENABLED"); v != "" {
		cfg.Scanner.Trivy.Enabled = v == "true" || v == "1"
	}
	if v := os.Getenv("TRIVY_DB_PATH"); v != "" {
		cfg.Scanner.Trivy.DBPath = v
	}
	if v := os.Getenv("XRAY_ENABLED"); v != "" {
		cfg.Scanner.Xray.Enabled = v == "true" || v == "1"
	}
	if v := os.Getenv("XRAY_URL"); v != "" {
		cfg.Scanner.Xray.URL = v
	}
	if os.Getenv("XRAY_TOKEN") != "" {
		cfg.Scanner.Xray.Credentials.EnvVar = "XRAY_TOKEN"
	}
	if v := os.Getenv("PARALLEL_SCANS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Scanning.ParallelScans = n
		}
	}
	if v := os.Getenv("SCAN_TIMEOUT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Scanning.TimeoutSeconds = n
		}
	}
}

// GetXrayToken returns the Xray token from env or empty string.
func (c *Config) GetXrayToken() string {
	envVar := c.Scanner.Xray.Credentials.EnvVar
	if envVar == "" {
		envVar = "XRAY_TOKEN"
	}
	return os.Getenv(envVar)
}

// GetParallelScans returns the number of parallel scans, capped at 10.
func (c *Config) GetParallelScans() int {
	n := c.Scanning.ParallelScans
	if n <= 0 {
		n = 5
	}
	if n > 10 {
		n = 10
	}
	return n
}

// GetTimeoutSeconds returns the per-image scan timeout.
func (c *Config) GetTimeoutSeconds() int {
	if c.Scanning.TimeoutSeconds <= 0 {
		return 300
	}
	return c.Scanning.TimeoutSeconds
}

// MatchPolicy returns the scanner name for the given image pattern.
func (c *Config) MatchPolicy(image string) string {
	for _, p := range c.ScannerPolicies {
		if matchGlobPattern(p.Pattern, image) {
			return p.Scanner
		}
	}
	return ""
}

// matchGlobPattern does simple glob matching (* matches any sequence).
// Supports patterns like "*.jfrog.io/*", "mycompany.azurecr.io/*", "*".
func matchGlobPattern(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	// Convert glob to regex-like matching: * -> .*
	// Escape other special chars. For simplicity, * is the only wildcard.
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), "\\*", ".*") + "$"
	matched, _ := regexp.MatchString(re, s)
	return matched
}
