package scanner

import (
	"strings"

	"image-scanner-executor/internal/config"
)

// Selector selects the appropriate vulnerability scanner for an image.
type Selector struct {
	scanners map[string]VulnerabilityScanner
	cfg      *config.Config
}

// NewSelector creates a new scanner selector.
func NewSelector(cfg *config.Config, scanners ...VulnerabilityScanner) *Selector {
	s := &Selector{
		scanners: make(map[string]VulnerabilityScanner),
		cfg:      cfg,
	}
	for _, sc := range scanners {
		s.scanners[strings.ToLower(sc.Name())] = sc
	}
	return s
}

// Select returns the scanner to use for the given image.
// Priority: 1) explicit override, 2) Artifactory (.jfrog.io) -> Xray, 3) policy match, 4) default.
func (s *Selector) Select(image string, override string) VulnerabilityScanner {
	// 1. Explicit override
	if override != "" {
		if sc := s.scanners[strings.ToLower(override)]; sc != nil && sc.IsAvailable() {
			return sc
		}
	}

	// 2. Artifactory image -> prefer Xray
	if strings.Contains(image, ".jfrog.io") {
		if sc := s.scanners["xray"]; sc != nil && sc.IsAvailable() && s.cfg.Scanner.Xray.Enabled {
			return sc
		}
	}

	// 3. Policy match
	if policy := s.cfg.MatchPolicy(image); policy != "" {
		if sc := s.scanners[strings.ToLower(policy)]; sc != nil && sc.IsAvailable() {
			return sc
		}
	}

	// 4. Default
	defaultName := strings.ToLower(s.cfg.Scanner.Default)
	if sc := s.scanners[defaultName]; sc != nil && sc.IsAvailable() {
		return sc
	}

	// Fallback: first available scanner
	for _, sc := range s.scanners {
		if sc.IsAvailable() {
			return sc
		}
	}

	return nil
}
