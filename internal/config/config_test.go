package config

import (
	"os"
	"testing"
)

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.Scanner.Default != "grype" {
		t.Errorf("default scanner: got %q", cfg.Scanner.Default)
	}
	if cfg.Scanning.ParallelScans != 5 {
		t.Errorf("parallel scans: got %d", cfg.Scanning.ParallelScans)
	}
}

func TestMatchPolicy(t *testing.T) {
	cfg := Default()
	cfg.ScannerPolicies = []ScannerPolicy{
		{Pattern: "*.jfrog.io/*", Scanner: "xray"},
		{Pattern: "mycompany.azurecr.io/*", Scanner: "grype"},
		{Pattern: "*", Scanner: "grype"},
	}

	tests := []struct {
		image string
		want string
	}{
		{"mycompany.jfrog.io/docker/myapp:v1", "xray"},
		{"mycompany.azurecr.io/foo/bar:latest", "grype"},
		{"docker.io/nginx:1.25", "grype"},
	}
	for _, tt := range tests {
		got := cfg.MatchPolicy(tt.image)
		if got != tt.want {
			t.Errorf("MatchPolicy(%q) = %q, want %q", tt.image, got, tt.want)
		}
	}
}

func TestGetParallelScans(t *testing.T) {
	cfg := Default()
	if got := cfg.GetParallelScans(); got != 5 {
		t.Errorf("GetParallelScans: got %d", got)
	}
	cfg.Scanning.ParallelScans = 20
	if got := cfg.GetParallelScans(); got != 10 {
		t.Errorf("GetParallelScans capped: got %d, want 10", got)
	}
}

func TestEnvOverrides(t *testing.T) {
	os.Setenv("SCANNER_DEFAULT", "trivy")
	os.Setenv("PARALLEL_SCANS", "8")
	defer os.Unsetenv("SCANNER_DEFAULT")
	defer os.Unsetenv("PARALLEL_SCANS")

	cfg := Default()
	ApplyEnvOverrides(cfg)
	if cfg.Scanner.Default != "trivy" {
		t.Errorf("SCANNER_DEFAULT: got %q", cfg.Scanner.Default)
	}
	if cfg.Scanning.ParallelScans != 8 {
		t.Errorf("PARALLEL_SCANS: got %d", cfg.Scanning.ParallelScans)
	}
}
