package service

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Masterminds/semver/v3"

	"image-scanner-executor/internal/registry"
	"image-scanner-executor/internal/scanner"
)

// FindSafestResult holds the result of finding the safest version.
type FindSafestResult struct {
	Current          scanner.ScanResult
	Safest           *scanner.ScanResult
	SafestVersion    string
	CandidatesChecked int
	VersionsEvaluated []VersionEval
	Recommendation    string
}

// VersionEval holds scan result for a candidate version.
type VersionEval struct {
	Version string
	TotalCVEs int
	Scanned  bool
}

// FindSafest finds the safest available version within version constraints.
func FindSafest(ctx context.Context, sel *scanner.Selector, regClient *registry.Client, opts FindSafestOptions) (FindSafestResult, error) {
	result := FindSafestResult{
		Current: scanner.ScanResult{},
	}

	sc := sel.Select(opts.ImageBase+":"+opts.CurrentVersion, opts.ScannerOverride)
	if sc == nil {
		return result, ErrNoScanner
	}

	// Scan current version
	currentImage := opts.ImageBase + ":" + opts.CurrentVersion
	cur, err := sc.Scan(ctx, currentImage)
	if err != nil {
		return result, err
	}
	result.Current = cur

	// List available tags
	tags, err := regClient.ListTags(ctx, opts.ImageBase)
	if err != nil {
		return result, fmt.Errorf("list tags: %w", err)
	}

	// Filter by constraint
	candidates := filterByConstraint(tags, opts.VersionConstraint, opts.CurrentVersion, opts.MaxVersionsToCheck)
	if len(candidates) == 0 {
		result.Recommendation = "NO_UPGRADE_AVAILABLE"
		return result, nil
	}

	// Scan candidates
	evals := make([]VersionEval, 0, len(candidates))
	var safest *scanner.ScanResult
	safestVersion := ""

	for _, tag := range candidates {
		img := opts.ImageBase + ":" + tag
		res, err := sc.Scan(ctx, img)
		evals = append(evals, VersionEval{
			Version:    tag,
			TotalCVEs:  res.TotalCVEs,
			Scanned:    err == nil,
		})
		if err != nil {
			continue
		}
		if safest == nil || res.TotalCVEs < safest.TotalCVEs {
			s := res
			safest = &s
			safestVersion = tag
		}
	}

	result.CandidatesChecked = len(candidates)
	result.VersionsEvaluated = evals
	result.Safest = safest
	result.SafestVersion = safestVersion

	if safest != nil {
		improvement := cur.TotalCVEs - safest.TotalCVEs
		result.Recommendation = fmt.Sprintf("UPGRADE_TO_%s", safestVersion)
		if improvement > 0 {
			result.Recommendation += fmt.Sprintf(" (improvement: %d CVEs fewer)", improvement)
		}
	} else {
		result.Recommendation = "NO_SAFER_VERSION_FOUND"
	}

	return result, nil
}

// FindSafestOptions holds options for find_safest.
type FindSafestOptions struct {
	ImageBase           string
	CurrentVersion      string
	VersionConstraint   string
	MaxVersionsToCheck  int
	Registry            string
	ScannerOverride     string
}

func filterByConstraint(tags []string, constraint, current string, max int) []string {
	if constraint == "" {
		constraint = ">=0.0.0"
	}

	c, err := semver.NewConstraint(constraint)
	if err != nil {
		return tags[:min(max, len(tags))]
	}

	var valid []string
	for _, t := range tags {
		v, err := semver.NewVersion(t)
		if err != nil {
			continue
		}
		if c.Check(v) {
			valid = append(valid, t)
		}
	}

	sort.Slice(valid, func(i, j int) bool {
		vi, _ := semver.NewVersion(valid[i])
		vj, _ := semver.NewVersion(valid[j])
		if vi == nil || vj == nil {
			return valid[i] < valid[j]
		}
		return vi.GreaterThan(vj)
	})

	if len(valid) > max {
		valid = valid[:max]
	}
	return valid
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ParseConstraint converts design doc constraints to semver format.
// ~1.24 -> ~1.24.0 (same minor), ^1.20 -> ^1.20.0 (same major), 1.24.x -> ~1.24.0
func ParseConstraint(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ">=0.0.0"
	}
	if strings.HasSuffix(s, ".x") {
		base := strings.TrimSuffix(s, ".x")
		if _, err := semver.NewVersion(base + ".0"); err == nil {
			return "~" + base + ".0"
		}
	}
	return s
}
