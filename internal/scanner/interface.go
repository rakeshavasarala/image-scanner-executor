package scanner

import (
	"context"
	"time"
)

// VulnerabilityScanner is the interface for vulnerability scanners.
type VulnerabilityScanner interface {
	Name() string
	Scan(ctx context.Context, image string) (ScanResult, error)
	IsAvailable() bool
	Configure(config map[string]interface{}) error
}

// Severity represents CVE severity levels.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityUnknown  Severity = "UNKNOWN"
)

// CVE represents a single vulnerability.
type CVE struct {
	ID          string  `json:"id"`
	Severity    Severity `json:"severity"`
	Package     string  `json:"package"`
	Version     string  `json:"version"`
	FixedIn     string  `json:"fixed_in"`
	Description string  `json:"description"`
	CVSSScore   float64 `json:"cvss_score"`
}

// BySeverity holds CVE counts per severity.
type BySeverity struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// ScanResult holds the result of a vulnerability scan.
type ScanResult struct {
	Image        string         `json:"image"`
	ScannerUsed  string         `json:"scanner_used"`
	ScanTimestamp time.Time     `json:"scan_timestamp"`
	TotalCVEs    int            `json:"total_cves"`
	BySeverity   BySeverity     `json:"by_severity"`
	CVEs         []CVE          `json:"cves"`
}

// IsVulnerable returns true if the scan found any vulnerabilities.
func (r *ScanResult) IsVulnerable() bool {
	return r.TotalCVEs > 0
}

// HasCriticalOrHigh returns true if critical or high severity CVEs exist.
func (r *ScanResult) HasCriticalOrHigh() bool {
	return r.BySeverity.Critical > 0 || r.BySeverity.High > 0
}
