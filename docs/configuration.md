# Configuration Reference

The image-scanner-executor loads configuration from a YAML file and applies environment variable overrides.

## Configuration File

Default path: none (use `-config /path/to/config.yaml` to specify).

### Full Example

```yaml
scanner:
  default: "grype"

  grype:
    enabled: true
    db_path: "/var/lib/grype/db"
    update_interval: "24h"
    update_on_startup: false
    cache_results: true
    cache_ttl: "1h"

  trivy:
    enabled: false
    db_path: "/var/lib/trivy/db"
    update_interval: "24h"

  xray:
    enabled: true
    url: "https://your-company.jfrog.io/xray"
    credentials:
      env_var: "XRAY_TOKEN"

scanner_policies:
  - pattern: "*.jfrog.io/*"
    scanner: "xray"
  - pattern: "*"
    scanner: "grype"

registries:
  - name: "artifactory"
    url: "your-company.jfrog.io"
    credentials:
      env_var: "ARTIFACTORY_TOKEN"
  - name: "dockerhub"
    url: "registry-1.docker.io"

scanning:
  parallel_scans: 5
  timeout_seconds: 300
  retry_on_failure: true
  max_retries: 3

version_finding:
  max_versions_to_check: 10
  default_constraint: "~MAJOR.MINOR"
```

## Environment Overrides

Environment variables override config file values:

| Variable | Config Path | Example |
|----------|--------------|---------|
| `SCANNER_DEFAULT` | scanner.default | grype |
| `GRYPE_ENABLED` | scanner.grype.enabled | true |
| `GRYPE_DB_PATH` | scanner.grype.db_path | /var/lib/grype/db |
| `TRIVY_ENABLED` | scanner.trivy.enabled | false |
| `TRIVY_DB_PATH` | scanner.trivy.db_path | /var/lib/trivy/db |
| `XRAY_ENABLED` | scanner.xray.enabled | true |
| `XRAY_URL` | scanner.xray.url | https://xray.example.com |
| `XRAY_TOKEN` | (sets credentials) | token-value |
| `PARALLEL_SCANS` | scanning.parallel_scans | 5 |
| `SCAN_TIMEOUT_SECONDS` | scanning.timeout_seconds | 300 |

## Scanner Policies

Policies match images by glob pattern and select the scanner:

- `*` - matches any image
- `*.jfrog.io/*` - matches Artifactory images
- `mycompany.azurecr.io/*` - matches ACR images

First matching policy wins. Artifactory images (`.jfrog.io`) automatically prefer Xray when enabled.
