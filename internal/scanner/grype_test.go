package scanner

import (
	"context"
	"testing"
)

const grypeFixture = `{
  "matches": [
    {
      "vulnerability": {
        "id": "CVE-2023-1234",
        "severity": "Critical",
        "cvss": [{"score": 9.8}]
      },
      "artifact": {
        "name": "openssl",
        "version": "1.1.1t"
      },
      "relatedVulnerabilities": [{
        "id": "CVE-2023-1234",
        "fixedInVersions": ["1.1.1w"]
      }]
    },
    {
      "vulnerability": {
        "id": "CVE-2023-5678",
        "severity": "High",
        "cvss": [{"score": 7.5}]
      },
      "artifact": {
        "name": "libssl",
        "version": "1.1.1t"
      },
      "relatedVulnerabilities": []
    }
  ]
}`

func TestGrypeParseOutput(t *testing.T) {
	g := NewGrypeScanner("", 300)
	result, err := g.parseOutput("nginx:1.25.0", []byte(grypeFixture))
	if err != nil {
		t.Fatalf("parseOutput failed: %v", err)
	}

	if result.Image != "nginx:1.25.0" {
		t.Errorf("Image: got %q", result.Image)
	}
	if result.ScannerUsed != "grype" {
		t.Errorf("ScannerUsed: got %q", result.ScannerUsed)
	}
	if result.TotalCVEs != 2 {
		t.Errorf("TotalCVEs: got %d", result.TotalCVEs)
	}
	if result.BySeverity.Critical != 1 {
		t.Errorf("BySeverity.Critical: got %d", result.BySeverity.Critical)
	}
	if result.BySeverity.High != 1 {
		t.Errorf("BySeverity.High: got %d", result.BySeverity.High)
	}
	if len(result.CVEs) != 2 {
		t.Errorf("CVEs length: got %d", len(result.CVEs))
	}
	if result.CVEs[0].FixedIn != "1.1.1w" {
		t.Errorf("CVEs[0].FixedIn: got %q", result.CVEs[0].FixedIn)
	}
	if result.CVEs[0].CVSSScore != 9.8 {
		t.Errorf("CVEs[0].CVSSScore: got %f", result.CVEs[0].CVSSScore)
	}
}

func TestGrypeName(t *testing.T) {
	g := NewGrypeScanner("", 0)
	if g.Name() != "grype" {
		t.Errorf("Name: got %q", g.Name())
	}
}

func TestGrypeScanUnavailable(t *testing.T) {
	// Scan when grype may not be installed - we mainly test it doesn't panic
	g := NewGrypeScanner("", 5)
	_, err := g.Scan(context.Background(), "nonexistent:latest")
	if err == nil {
		t.Log("Scan expected to fail when grype not found or image invalid")
	}
}

func TestNormalizeSeverity(t *testing.T) {
	tests := []struct {
		in   string
		want Severity
	}{
		{"Critical", SeverityCritical},
		{"critical", SeverityCritical},
		{"HIGH", SeverityHigh},
		{"Medium", SeverityMedium},
		{"low", SeverityLow},
		{"unknown", SeverityUnknown},
	}
	for _, tt := range tests {
		got := normalizeSeverity(tt.in)
		if got != tt.want {
			t.Errorf("normalizeSeverity(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}
