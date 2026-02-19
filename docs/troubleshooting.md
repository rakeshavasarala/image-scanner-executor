# Troubleshooting

## Common Issues

### "no available scanner"

**Cause:** No scanner is installed or configured.

**Fix:**
- Install Grype: `curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin`
- Or enable Xray with valid `XRAY_TOKEN` for Artifactory images
- Or enable Trivy: `scanner.trivy.enabled: true`

### Grype "database not found"

**Cause:** Grype needs to download its vulnerability database on first run.

**Fix:**
```bash
grype db update
# Or set GRYPE_DB_PATH to a writable directory
```

### Xray "401 Unauthorized"

**Cause:** Invalid or missing Xray token.

**Fix:**
- Set `XRAY_TOKEN` environment variable
- Or configure `scanner.xray.credentials.env_var` and ensure the variable is set

### Helm "chart not found"

**Cause:** `chart_path` does not exist or is not a valid Helm chart.

**Fix:**
- Use absolute path: `/path/to/chart`
- Ensure chart has `Chart.yaml` and `templates/` directory

### image.find_safest returns no candidates

**Cause:** Registry API may not support tag listing, or version constraint filters all tags.

**Fix:**
- For Docker Hub, ensure image is public or credentials are configured
- Relax version constraint (e.g., use `^1.0` instead of `~1.24`)
- Check registry configuration in config file

## Logging

Set log level via environment:
```bash
LOG_LEVEL=debug ./image-scanner-executor
```

## Metrics

Prometheus metrics are exposed at `:9090/metrics`:

- `image_scans_total` - Total scans by scanner, severity, outcome
- `image_scan_duration_seconds` - Scan duration histogram
- `image_cves_found_total` - CVEs found by severity
- `scanner_available` - Scanner availability (1 or 0)
