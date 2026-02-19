package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const xrayName = "xray"

// xraySummaryResponse represents the Xray artifact summary API response.
type xraySummaryResponse struct {
	Artifacts []xrayArtifact `json:"artifacts"`
}

type xrayArtifact struct {
	General xrayGeneral `json:"general"`
	Issues  []xrayIssue `json:"issues"`
}

type xrayGeneral struct {
	ComponentID string `json:"component_id"`
}

type xrayIssue struct {
	IssueID   string `json:"issue_id"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Component string `json:"component"`
}

// XrayScanner implements VulnerabilityScanner using the JFrog Xray REST API.
type XrayScanner struct {
	baseURL string
	token   string
	client  *http.Client
}

// NewXrayScanner creates a new Xray scanner.
func NewXrayScanner(baseURL, token string, timeout time.Duration) *XrayScanner {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &XrayScanner{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		token:   token,
		client: &http.Client{
			Timeout: timeout,
		},
	}
}

// Name returns the scanner name.
func (x *XrayScanner) Name() string {
	return xrayName
}

// IsAvailable checks if Xray is reachable and configured.
func (x *XrayScanner) IsAvailable() bool {
	return x.baseURL != "" && x.token != ""
}

// Configure applies configuration to the scanner.
func (x *XrayScanner) Configure(config map[string]interface{}) error {
	if v, ok := config["xray_url"].(string); ok && v != "" {
		x.baseURL = strings.TrimSuffix(v, "/")
	}
	if v, ok := config["xray_token"].(string); ok {
		x.token = v
	}
	return nil
}

// Scan queries Xray for vulnerability data on the image.
func (x *XrayScanner) Scan(ctx context.Context, image string) (ScanResult, error) {
	path := "docker://" + image
	apiURL := x.baseURL + "/api/v1/summary/artifact?path=" + url.QueryEscape(path)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return ScanResult{}, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+x.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := x.client.Do(req)
	if err != nil {
		return ScanResult{}, fmt.Errorf("xray request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return ScanResult{
			Image:         image,
			ScannerUsed:   xrayName,
			ScanTimestamp: time.Now().UTC(),
			TotalCVEs:     0,
			BySeverity:    BySeverity{},
			CVEs:          []CVE{},
		}, nil
	}

	if resp.StatusCode != http.StatusOK {
		return ScanResult{}, fmt.Errorf("xray API returned %d", resp.StatusCode)
	}

	var out xraySummaryResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ScanResult{}, fmt.Errorf("parse xray response: %w", err)
	}

	return x.parseResponse(image, &out)
}

func (x *XrayScanner) parseResponse(image string, out *xraySummaryResponse) (ScanResult, error) {
	result := ScanResult{
		Image:         image,
		ScannerUsed:   xrayName,
		ScanTimestamp: time.Now().UTC(),
		TotalCVEs:     0,
		BySeverity:    BySeverity{},
		CVEs:          []CVE{},
	}

	for _, art := range out.Artifacts {
		for _, issue := range art.Issues {
			sev := normalizeSeverity(issue.Severity)
			result.BySeverity.add(sev)
			result.TotalCVEs++

			pkg, ver := parseComponent(issue.Component)
			result.CVEs = append(result.CVEs, CVE{
				ID:          issue.IssueID,
				Severity:    sev,
				Package:     pkg,
				Version:     ver,
				Description: issue.Summary,
			})
		}
	}

	return result, nil
}

func parseComponent(comp string) (pkg, ver string) {
	idx := strings.LastIndex(comp, ":")
	if idx >= 0 {
		return comp[:idx], comp[idx+1:]
	}
	return comp, ""
}
