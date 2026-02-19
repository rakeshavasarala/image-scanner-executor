package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
)

var (
	// ScansTotal counts total image scans by scanner, severity, outcome.
	ScansTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "image_scans_total",
			Help: "Total number of image scans",
		},
		[]string{"scanner", "severity", "outcome"},
	)

	// ScanDurationSeconds records scan duration by scanner.
	ScanDurationSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "image_scan_duration_seconds",
			Help:    "Duration of image scans in seconds",
			Buckets: prometheus.ExponentialBuckets(1, 2, 10),
		},
		[]string{"scanner"},
	)

	// CVEsFoundTotal counts CVEs found by severity and scanner.
	CVEsFoundTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "image_cves_found_total",
			Help: "Total CVEs found by severity",
		},
		[]string{"severity", "scanner"},
	)

	// ScannerAvailable indicates scanner availability (1=available, 0=unavailable).
	ScannerAvailable = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "scanner_available",
			Help: "Scanner availability (1=available, 0=unavailable)",
		},
		[]string{"scanner"},
	)

	// ScannerDBAgeHours records age of scanner vulnerability database.
	ScannerDBAgeHours = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "scanner_db_age_hours",
			Help: "Age of scanner vulnerability database in hours",
		},
		[]string{"scanner"},
	)
)

func init() {
	prometheus.MustRegister(
		ScansTotal,
		ScanDurationSeconds,
		CVEsFoundTotal,
		ScannerAvailable,
		ScannerDBAgeHours,
	)
}
