package scanner

import (
	"context"
	"image-scanner-executor/internal/config"
	"testing"
)

type mockGrype struct{ avail bool }

func (m *mockGrype) Name() string { return "grype" }
func (m *mockGrype) Scan(_ context.Context, _ string) (ScanResult, error) {
	return ScanResult{}, nil
}
func (m *mockGrype) IsAvailable() bool { return m.avail }
func (m *mockGrype) Configure(_ map[string]interface{}) error { return nil }

type mockXray struct{ avail bool }

func (m *mockXray) Name() string { return "xray" }
func (m *mockXray) Scan(_ context.Context, _ string) (ScanResult, error) {
	return ScanResult{}, nil
}
func (m *mockXray) IsAvailable() bool { return m.avail }
func (m *mockXray) Configure(_ map[string]interface{}) error { return nil }

func TestSelectorOverride(t *testing.T) {
	cfg := config.Default()
	sel := NewSelector(cfg, &mockGrype{true}, &mockXray{true})

	sc := sel.Select("nginx:1.25", "xray")
	if sc == nil || sc.Name() != "xray" {
		t.Errorf("override xray: got %v", sc)
	}
	sc = sel.Select("nginx:1.25", "grype")
	if sc == nil || sc.Name() != "grype" {
		t.Errorf("override grype: got %v", sc)
	}
}

func TestSelectorDefault(t *testing.T) {
	cfg := config.Default()
	sel := NewSelector(cfg, &mockGrype{true}, &mockXray{true})

	sc := sel.Select("nginx:1.25", "")
	if sc == nil || sc.Name() != "grype" {
		t.Errorf("default: got %v", sc)
	}
}

func TestSelectorArtifactoryPrefersXray(t *testing.T) {
	cfg := config.Default()
	cfg.Scanner.Xray.Enabled = true
	sel := NewSelector(cfg, &mockGrype{true}, &mockXray{true})

	sc := sel.Select("mycompany.jfrog.io/docker/myapp:v1", "")
	if sc == nil || sc.Name() != "xray" {
		t.Errorf("artifactory image: got %v, want xray", sc)
	}
}
