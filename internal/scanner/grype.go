package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const grypeName = "grype"

// grypeJSON represents the Grype JSON output structure.
type grypeJSON struct {
	Matches []grypeMatch `json:"matches"`
}

type grypeMatch struct {
	Vulnerability grypeVuln   `json:"vulnerability"`
	Artifact      grypeArtifact `json:"artifact"`
	RelatedVulns  []grypeRelatedVuln `json:"relatedVulnerabilities"`
}

type grypeVuln struct {
	ID       string  `json:"id"`
	Severity string  `json:"severity"`
	CVSS     []struct {
		Score float64 `json:"score"`
	} `json:"cvss"`
}

type grypeArtifact struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type grypeRelatedVuln struct {
	FixedInVersions []string `json:"fixedInVersions"`
}

// GrypeScanner implements VulnerabilityScanner using the Grype CLI.
type GrypeScanner struct {
	dbPath  string
	timeout time.Duration
}

// NewGrypeScanner creates a new Grype scanner.
func NewGrypeScanner(dbPath string, timeoutSeconds int) *GrypeScanner {
	timeout := 300 * time.Second
	if timeoutSeconds > 0 {
		timeout = time.Duration(timeoutSeconds) * time.Second
	}
	return &GrypeScanner{
		dbPath:  dbPath,
		timeout: timeout,
	}
}

// Name returns the scanner name.
func (g *GrypeScanner) Name() string {
	return grypeName
}

// IsAvailable checks if Grype is installed and executable.
func (g *GrypeScanner) IsAvailable() bool {
	_, err := exec.LookPath("grype")
	return err == nil
}

// Configure applies configuration to the scanner.
func (g *GrypeScanner) Configure(config map[string]interface{}) error {
	if v, ok := config["grype_db_path"].(string); ok && v != "" {
		g.dbPath = v
	}
	if v, ok := config["timeout_seconds"].(int); ok && v > 0 {
		g.timeout = time.Duration(v) * time.Second
	}
	return nil
}

// Scan runs Grype against the image and returns the parsed result.
func (g *GrypeScanner) Scan(ctx context.Context, image string) (ScanResult, error) {
	args := []string{image, "-o", "json"}
	if g.dbPath != "" {
		args = append([]string{"--db", "file:" + g.dbPath}, args...)
	}

	cmd := exec.CommandContext(ctx, "grype", args...)
	cmd.Env = append(cmd.Env, "GRYPE_DB_CACHE_DIR="+g.dbPath)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return ScanResult{}, fmt.Errorf("grype scan failed: %w (output: %s)", err, string(output))
	}

	return g.parseOutput(image, output)
}

func (g *GrypeScanner) parseOutput(image string, data []byte) (ScanResult, error) {
	var out grypeJSON
	if err := json.Unmarshal(data, &out); err != nil {
		return ScanResult{}, fmt.Errorf("parse grype output: %w", err)
	}

	result := ScanResult{
		Image:         image,
		ScannerUsed:   grypeName,
		ScanTimestamp: time.Now().UTC(),
		TotalCVEs:     len(out.Matches),
		BySeverity:    BySeverity{},
		CVEs:          make([]CVE, 0, len(out.Matches)),
	}

	seen := make(map[string]bool)
	for _, m := range out.Matches {
		sev := normalizeSeverity(m.Vulnerability.Severity)
		result.BySeverity.add(sev)

		fixedIn := ""
		if len(m.RelatedVulns) > 0 && len(m.RelatedVulns[0].FixedInVersions) > 0 {
			fixedIn = m.RelatedVulns[0].FixedInVersions[0]
		}

		cvssScore := 0.0
		if len(m.Vulnerability.CVSS) > 0 {
			cvssScore = m.Vulnerability.CVSS[0].Score
		}

		// Deduplicate by CVE ID + package
		key := m.Vulnerability.ID + ":" + m.Artifact.Name
		if !seen[key] {
			seen[key] = true
			result.CVEs = append(result.CVEs, CVE{
				ID:          m.Vulnerability.ID,
				Severity:    sev,
				Package:     m.Artifact.Name,
				Version:     m.Artifact.Version,
				FixedIn:     fixedIn,
				CVSSScore:   cvssScore,
			})
		}
	}

	return result, nil
}

func (b *BySeverity) add(s Severity) {
	switch s {
	case SeverityCritical:
		b.Critical++
	case SeverityHigh:
		b.High++
	case SeverityMedium:
		b.Medium++
	case SeverityLow:
		b.Low++
	}
}

func normalizeSeverity(s string) Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH":
		return SeverityHigh
	case "MEDIUM":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	default:
		return SeverityUnknown
	}
}
