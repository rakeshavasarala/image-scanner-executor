package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"time"
)

const trivyName = "trivy"

// trivyJSON represents the Trivy JSON output structure.
type trivyJSON struct {
	Results []trivyResult `json:"Results"`
}

type trivyResult struct {
	Vulnerabilities []trivyVuln `json:"Vulnerabilities"`
}

type trivyVuln struct {
	VulnerabilityID  string   `json:"VulnerabilityID"`
	Severity         string   `json:"Severity"`
	PkgName          string   `json:"PkgName"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Description      string   `json:"Description"`
	CVSS             map[string]trivyCVSS `json:"CVSS"`
}

type trivyCVSS struct {
	V3Score float64 `json:"V3Score"`
}

// TrivyScanner implements VulnerabilityScanner using the Trivy CLI.
type TrivyScanner struct {
	dbPath  string
	timeout time.Duration
}

// NewTrivyScanner creates a new Trivy scanner.
func NewTrivyScanner(dbPath string, timeoutSeconds int) *TrivyScanner {
	timeout := 300 * time.Second
	if timeoutSeconds > 0 {
		timeout = time.Duration(timeoutSeconds) * time.Second
	}
	return &TrivyScanner{
		dbPath:  dbPath,
		timeout: timeout,
	}
}

// Name returns the scanner name.
func (t *TrivyScanner) Name() string {
	return trivyName
}

// IsAvailable checks if Trivy is installed and executable.
func (t *TrivyScanner) IsAvailable() bool {
	_, err := exec.LookPath("trivy")
	return err == nil
}

// Configure applies configuration to the scanner.
func (t *TrivyScanner) Configure(config map[string]interface{}) error {
	if v, ok := config["trivy_db_path"].(string); ok && v != "" {
		t.dbPath = v
	}
	if v, ok := config["timeout_seconds"].(int); ok && v > 0 {
		t.timeout = time.Duration(v) * time.Second
	}
	return nil
}

// Scan runs Trivy against the image and returns the parsed result.
func (t *TrivyScanner) Scan(ctx context.Context, image string) (ScanResult, error) {
	args := []string{"image", "-f", "json", "--quiet", image}
	if t.dbPath != "" {
		args = append(args, "--cache-dir", t.dbPath)
	}

	cmd := exec.CommandContext(ctx, "trivy", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return ScanResult{}, fmt.Errorf("trivy scan failed: %w (output: %s)", err, string(output))
	}

	return t.parseOutput(image, output)
}

func (t *TrivyScanner) parseOutput(image string, data []byte) (ScanResult, error) {
	var out trivyJSON
	if err := json.Unmarshal(data, &out); err != nil {
		return ScanResult{}, fmt.Errorf("parse trivy output: %w", err)
	}

	result := ScanResult{
		Image:         image,
		ScannerUsed:   trivyName,
		ScanTimestamp: time.Now().UTC(),
		TotalCVEs:     0,
		BySeverity:    BySeverity{},
		CVEs:          []CVE{},
	}

	for _, res := range out.Results {
		for _, v := range res.Vulnerabilities {
			sev := normalizeSeverity(v.Severity)
			result.BySeverity.add(sev)
			result.TotalCVEs++

			cvssScore := 0.0
			if v.CVSS != nil {
				for _, c := range v.CVSS {
					if c.V3Score > cvssScore {
						cvssScore = c.V3Score
					}
				}
			}

			result.CVEs = append(result.CVEs, CVE{
				ID:          v.VulnerabilityID,
				Severity:    sev,
				Package:     v.PkgName,
				Version:     v.InstalledVersion,
				FixedIn:     v.FixedVersion,
				Description: v.Description,
				CVSSScore:   cvssScore,
			})
		}
	}

	return result, nil
}
