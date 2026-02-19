# Image Scanner Executor

Standalone gRPC executor service for container image vulnerability scanning. Integrates with OpsControlRoom (OCR) and Renovate workflows.

## Features

- **Multi-scanner support:** Grype (default), Trivy, JFrog Xray
- **Smart scanner selection:** Auto-use Xray for Artifactory images
- **Batch scanning:** Parallel scanning with deduplication
- **Version comparison:** Determine if updates improve security
- **Helm integration:** Extract and scan all images in charts
- **Find alternatives:** Discover safest available versions

## Quick Start

### Prerequisites

- Go 1.21+
- Grype (for scanning)
- Helm (for chart extraction)

### Run locally

```bash
# Install Grype
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Build and run
go build -o image-scanner-executor ./cmd/image-scanner-executor/
./image-scanner-executor -port 50051
```

### Test with grpcurl

```bash
# Describe supported step types
grpcurl -plaintext localhost:50051 executor.v1.Executor/Describe

# Scan an image
grpcurl -plaintext -d '{
  "step_type": "image.scan",
  "parameters": {
    "image": "nginx:1.25.0"
  }
}' localhost:50051 executor.v1.Executor/Execute
```

## Step Types

| Step Type | Description |
|-----------|-------------|
| `image.scan` | Scan a single image for vulnerabilities |
| `image.scan_batch` | Scan multiple images in parallel |
| `image.compare` | Compare security of two image versions |
| `image.find_safest` | Find safest version within constraints |
| `helm.extract_images` | Extract images from a Helm chart |
| `helm.scan_all` | Extract and scan all chart images |

## Configuration

Configuration is loaded from a YAML file and environment variables. See [docs/configuration.md](docs/configuration.md) for full reference.

```yaml
# config/image-scanner.yaml
scanner:
  default: grype
  grype:
    enabled: true
    db_path: /var/lib/grype/db
  xray:
    enabled: true
    url: https://your-company.jfrog.io/xray
```

### Environment Variables

| Variable | Description |
|----------|-------------|
| `SCANNER_DEFAULT` | Default scanner (grype, trivy, xray) |
| `GRYPE_DB_PATH` | Grype vulnerability DB path |
| `XRAY_URL` | JFrog Xray API URL |
| `XRAY_TOKEN` | Xray API token |
| `PARALLEL_SCANS` | Max concurrent scans (default: 5) |
| `SCAN_TIMEOUT_SECONDS` | Per-image timeout (default: 300) |

## Docker

```bash
docker build -t image-scanner-executor .
docker run -p 50051:50051 -p 9090:9090 image-scanner-executor
```

With Trivy:

```bash
docker build --build-arg INSTALL_TRIVY=true -t image-scanner-executor .
```

## Kubernetes

```bash
kubectl apply -f deploy/k8s/
```

## Endpoints

- **gRPC:** `:50051` - Executor service
- **Metrics:** `:9090/metrics` - Prometheus metrics
- **Health:** `:9090/health` - HTTP health check

## License

See LICENSE file.
