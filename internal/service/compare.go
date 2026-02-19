package service

import (
	"context"
	"fmt"

	"image-scanner-executor/internal/scanner"
)

// CompareVerdict is the result of comparing two image versions.
type CompareVerdict string

const (
	VerdictSafer CompareVerdict = "SAFER"
	VerdictWorse CompareVerdict = "WORSE"
	VerdictEqual CompareVerdict = "EQUAL"
)

// CompareRecommendation is the upgrade recommendation.
type CompareRecommendation string

const (
	RecUpgradeRecommended    CompareRecommendation = "UPGRADE_RECOMMENDED"
	RecUpgradeNotRecommended CompareRecommendation = "UPGRADE_NOT_RECOMMENDED"
	RecNoChange             CompareRecommendation = "NO_CHANGE"
)

// CompareResult holds the result of comparing two image scans.
type CompareResult struct {
	Verdict        CompareVerdict
	Recommendation CompareRecommendation
	ScannerUsed    string
	Current        scanner.ScanResult
	New            scanner.ScanResult
	Improvement    struct {
		Critical int
		High     int
		Medium   int
		Low      int
		Total    int
	}
}

// Compare scans both images and returns the comparison result.
func Compare(ctx context.Context, sel *scanner.Selector, currentImage, newImage, scannerOverride string) (CompareResult, error) {
	sc := sel.Select(currentImage, scannerOverride)
	if sc == nil {
		return CompareResult{}, ErrNoScanner
	}

	cur, err := sc.Scan(ctx, currentImage)
	if err != nil {
		return CompareResult{}, err
	}

	newRes, err := sc.Scan(ctx, newImage)
	if err != nil {
		return CompareResult{}, err
	}

	improvement := struct {
		Critical int
		High     int
		Medium   int
		Low      int
		Total    int
	}{
		Critical: cur.BySeverity.Critical - newRes.BySeverity.Critical,
		High:     cur.BySeverity.High - newRes.BySeverity.High,
		Medium:   cur.BySeverity.Medium - newRes.BySeverity.Medium,
		Low:      cur.BySeverity.Low - newRes.BySeverity.Low,
		Total:    cur.TotalCVEs - newRes.TotalCVEs,
	}

	verdict := computeVerdict(cur, newRes)
	rec := computeRecommendation(verdict)

	return CompareResult{
		Verdict:        verdict,
		Recommendation: rec,
		ScannerUsed:    sc.Name(),
		Current:        cur,
		New:            newRes,
		Improvement:    improvement,
	}, nil
}

func computeVerdict(cur, new scanner.ScanResult) CompareVerdict {
	curCrit := cur.BySeverity.Critical
	curHigh := cur.BySeverity.High
	newCrit := new.BySeverity.Critical
	newHigh := new.BySeverity.High

	if newCrit < curCrit {
		return VerdictSafer
	}
	if newCrit > curCrit {
		return VerdictWorse
	}
	if newHigh < curHigh {
		return VerdictSafer
	}
	if newHigh > curHigh {
		return VerdictWorse
	}
	return VerdictEqual
}

func computeRecommendation(v CompareVerdict) CompareRecommendation {
	switch v {
	case VerdictSafer:
		return RecUpgradeRecommended
	case VerdictWorse:
		return RecUpgradeNotRecommended
	default:
		return RecNoChange
	}
}

var ErrNoScanner = fmt.Errorf("no available scanner")
