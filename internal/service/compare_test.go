package service

import (
	"context"
	"image-scanner-executor/internal/config"
	"image-scanner-executor/internal/scanner"
	"testing"
)

type mockCompareScanner struct {
	cur scanner.ScanResult
	new scanner.ScanResult
}

func (m *mockCompareScanner) Name() string { return "mock" }
func (m *mockCompareScanner) Scan(_ context.Context, image string) (scanner.ScanResult, error) {
	if image == "current:1.0" {
		return m.cur, nil
	}
	return m.new, nil
}
func (m *mockCompareScanner) IsAvailable() bool { return true }
func (m *mockCompareScanner) Configure(_ map[string]interface{}) error { return nil }

func TestComputeVerdict(t *testing.T) {
	tests := []struct {
		curCrit, curHigh int
		newCrit, newHigh int
		want             CompareVerdict
	}{
		{3, 10, 2, 8, VerdictSafer},   // fewer critical
		{3, 10, 3, 8, VerdictSafer},   // same critical, fewer high
		{3, 10, 4, 5, VerdictWorse},   // more critical
		{3, 10, 3, 12, VerdictWorse},  // same critical, more high
		{3, 10, 3, 10, VerdictEqual},  // same
	}
	for _, tt := range tests {
		cur := scanner.ScanResult{BySeverity: scanner.BySeverity{Critical: tt.curCrit, High: tt.curHigh}}
		new := scanner.ScanResult{BySeverity: scanner.BySeverity{Critical: tt.newCrit, High: tt.newHigh}}
		got := computeVerdict(cur, new)
		if got != tt.want {
			t.Errorf("computeVerdict(%d,%d vs %d,%d) = %v, want %v",
				tt.curCrit, tt.curHigh, tt.newCrit, tt.newHigh, got, tt.want)
		}
	}
}

func TestComputeRecommendation(t *testing.T) {
	if computeRecommendation(VerdictSafer) != RecUpgradeRecommended {
		t.Error("SAFER should recommend upgrade")
	}
	if computeRecommendation(VerdictWorse) != RecUpgradeNotRecommended {
		t.Error("WORSE should not recommend upgrade")
	}
	if computeRecommendation(VerdictEqual) != RecNoChange {
		t.Error("EQUAL should be no change")
	}
}

func TestCompare(t *testing.T) {
	cfg := config.Default()
	mock := &mockCompareScanner{
		cur: scanner.ScanResult{
			Image: "current:1.0",
			BySeverity: scanner.BySeverity{Critical: 3, High: 10},
			TotalCVEs: 50,
		},
		new: scanner.ScanResult{
			Image: "new:1.1",
			BySeverity: scanner.BySeverity{Critical: 2, High: 8},
			TotalCVEs: 45,
		},
	}
	sel := scanner.NewSelector(cfg, mock)

	result, err := Compare(context.Background(), sel, "current:1.0", "new:1.1", "")
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if result.Verdict != VerdictSafer {
		t.Errorf("Verdict: got %v", result.Verdict)
	}
	if result.Improvement.Critical != 1 {
		t.Errorf("Improvement.Critical: got %d", result.Improvement.Critical)
	}
	if result.Improvement.Total != 5 {
		t.Errorf("Improvement.Total: got %d", result.Improvement.Total)
	}
}
