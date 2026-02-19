# Image Scanner Executor - Design Document

**Version:** 1.0  
**Date:** 2026-02-19  
**Status:** Ready for Implementation  

---

## Table of Contents

1. [Overview](#overview)
2. [Responsibilities](#responsibilities)
3. [Step Types](#step-types)
4. [Scanner Support](#scanner-support)
5. [Architecture](#architecture)
6. [Configuration](#configuration)
7. [Implementation Tasks](#implementation-tasks)
8. [Deployment](#deployment)
9. [Testing](#testing)
10. [Monitoring](#monitoring)

---

## Overview

### Purpose

Standalone gRPC executor service for container image vulnerability scanning. Provides security analysis capabilities that integrate with Renovate workflows and cluster management.

### Key Features

- **Multi-scanner support:** Grype (default), Trivy, JFrog Xray
- **Smart scanner selection:** Auto-use Xray for Artifactory images
- **Batch scanning:** Parallel scanning with deduplication
- **Version comparison:** Determine if updates improve security
- **Helm integration:** Extract and scan all images in charts
- **Find alternatives:** Discover safest available versions

### Technology Stack

- **Language:** Go 1.21+
- **Scanners:** Grype (CLI), Trivy (CLI), Xray (REST API)
- **Helm:** `helm template` for chart parsing
- **gRPC:** Uses ocr-executor-proto
- **Container:** Alpine-based image with scanner tools

---

## Responsibilities

### What This Executor Does

✅ Scan container images for CVEs  
✅ Compare security posture of two image versions  
✅ Find safest available version within constraints  
✅ Extract images from Helm charts  
✅ Batch scan with parallelization  
✅ Smart scanner selection based on image registry  

### What This Executor Does NOT Do

❌ Access Kubernetes clusters (use K8s executor)  
❌ Trigger GitLab pipelines (use GitLab executor)  
❌ Deploy or manage infrastructure  
❌ Store scan results long-term (stateless)  

---

## Step Types

### 1. `image.scan`

**Purpose:** Scan a single container image for vulnerabilities

**Parameters:**
```yaml
image: string (required)          # Full image reference (e.g., "nginx:1.25.0")
scanner: string                   # grype|trivy|xray (optional, auto-select)
severity_threshold: string        # CRITICAL|HIGH|MEDIUM|LOW
registry_credentials: string      # Secret reference for private registries
```

**Output:**
```yaml
image: "nginx:1.25.0"
scanner_used: "grype"
scan_timestamp: "2026-02-19T10:30:00Z"
total_cves: 45

by_severity:
  critical: 2
  high: 8
  medium: 20
  low: 15

cves:
  - id: "CVE-2023-1234"
    severity: "CRITICAL"
    package: "openssl"
    version: "1.1.1t"
    fixed_in: "1.1.1w"
    description: "Buffer overflow in SSL/TLS"
    cvss_score: 9.8
```

**Use Case:**
```yaml
- name: scan-nginx
  type: image.scan
  with:
    image: "nginx:1.25.0"
    severity_threshold: "HIGH"
```

---

### 2. `image.compare`

**Purpose:** Compare security posture of two image versions

**Parameters:**
```yaml
current_image: string (required)   # Current version
new_image: string (required)       # Proposed version
scanner: string                    # Optional override
```

**Output:**
```yaml
verdict: "SAFER" | "WORSE" | "EQUAL"
scanner_used: "grype"

current:
  image: "nginx:1.24.0"
  total_cves: 50
  critical: 3
  high: 10
  medium: 22
  low: 15

new:
  image: "nginx:1.25.0"
  total_cves: 45
  critical: 2
  high: 8
  medium: 20
  low: 15

improvement:
  critical: -1      # Reduced by 1 (negative = improvement)
  high: -2
  medium: -2
  low: 0
  total: -5

recommendation: "UPGRADE_RECOMMENDED"
```

**Verdict Logic:**
- `SAFER`: Fewer critical OR (same critical AND fewer high)
- `WORSE`: More critical OR (same critical AND more high)
- `EQUAL`: Same critical and same high

**Use Case:**
```yaml
- name: compare-versions
  type: image.compare
  with:
    current_image: "myapp:v1.2.3"
    new_image: "myapp:v1.2.4"
```

---

### 3. `image.scan_batch`

**Purpose:** Scan multiple images efficiently (parallel, deduplicated)

**Parameters:**
```yaml
images: []string (required)       # List of image references
scanner: string
severity_threshold: string
parallel: int                     # Concurrent scans (default: 5, max: 10)
```

**Output:**
```yaml
total_scanned: 28
scan_duration_seconds: 45
scanner_used: "grype"

summary:
  vulnerable: 12
  clean: 16
  critical: 5
  high: 15
  medium: 34
  low: 89

results:
  - image: "myapp:v1.2.3"
    vulnerable: true
    total_cves: 12
    by_severity:
      critical: 2
      high: 5
      medium: 3
      low: 2
  
  - image: "nginx:1.24.0"
    vulnerable: true
    total_cves: 50
    by_severity:
      critical: 3
      high: 10
      medium: 22
      low: 15
  
  - image: "busybox:1.36"
    vulnerable: false
    total_cves: 0
```

**Implementation Notes:**
- Automatically deduplicates images before scanning
- Scans in parallel (configurable workers)
- Returns aggregated summary + per-image results

**Use Case:**
```yaml
- name: scan-all-images
  type: image.scan_batch
  with:
    images:
      - "myapp:v1.2.3"
      - "nginx:1.24.0"
      - "busybox:1.36"
      - "myapp:v1.2.3"  # Duplicate - scanned only once
    parallel: 5
```

---

### 4. `image.find_safest`

**Purpose:** Find the safest available version within version constraints

**Parameters:**
```yaml
image_base: string (required)      # Image name without tag (e.g., "nginx")
current_version: string (required) # Current tag (e.g., "1.24.0")
version_constraint: string         # Semver constraint (e.g., "~1.24" = 1.24.x)
max_versions_to_check: int         # Default: 10
registry: string                   # Registry to search (default: Docker Hub)
scanner: string
```

**Output:**
```yaml
current:
  version: "1.24.0"
  total_cves: 50
  critical: 3
  high: 10

safest:
  version: "1.24.5"
  total_cves: 20
  critical: 0
  high: 3
  improvement: 30  # CVEs fewer than current

candidates_checked: 6
versions_evaluated:
  - version: "1.24.1"
    total_cves: 48
    scanned: true
  - version: "1.24.2"
    total_cves: 45
    scanned: true
  - version: "1.24.3"
    total_cves: 30
    scanned: true
  - version: "1.24.4"
    total_cves: 25
    scanned: true
  - version: "1.24.5"
    total_cves: 20  # ← Safest
    scanned: true
  - version: "1.24.6"
    total_cves: 22
    scanned: true

recommendation: "UPGRADE_TO_1.24.5"
```

**Version Constraint Examples:**
- `~1.24` → 1.24.0 - 1.24.999 (same minor)
- `^1.20` → 1.20.0 - 1.999.999 (same major)
- `1.24.x` → 1.24.0 - 1.24.999
- None specified → Check all available versions

**Use Case:**
```yaml
- name: find-safest-nginx
  type: image.find_safest
  with:
    image_base: "nginx"
    current_version: "1.24.0"
    version_constraint: "~1.24"  # Stay in 1.24.x
    max_versions_to_check: 10
```

---

### 5. `helm.extract_images`

**Purpose:** Extract all container images referenced in a Helm chart

**Parameters:**
```yaml
chart_path: string          # Local path to chart directory
chart_url: string           # Or Helm repo URL (chart_name@version)
values_file: string         # Path to values file
values: map                 # Inline values override
release_name: string        # For rendering (default: "release")
namespace: string           # For rendering (default: "default")
```

**Output:**
```yaml
chart_name: "myapp"
chart_version: "1.2.3"
total_images: 5

images:
  - name: "app"
    image: "myapp:v1.2.3"
    container: "main"
    chart_path: "templates/deployment.yaml"
    image_pull_policy: "IfNotPresent"
  
  - name: "sidecar"
    image: "envoy:v1.28.0"
    container: "proxy"
    chart_path: "templates/deployment.yaml"
    image_pull_policy: "Always"
  
  - name: "init"
    image: "busybox:1.36"
    container: "init-db"
    chart_path: "templates/job.yaml"
    image_pull_policy: "IfNotPresent"
```

**Implementation:**
```bash
# Render chart to YAML
helm template release-name ./chart \
  -f values.yaml \
  -n namespace \
  > rendered.yaml

# Parse YAML, extract:
# - spec.containers[].image
# - spec.initContainers[].image
```

**Use Case:**
```yaml
- name: extract-chart-images
  type: helm.extract_images
  with:
    chart_path: "/charts/myapp"
    values_file: "values.prod.yaml"
```

---

### 6. `helm.scan_all`

**Purpose:** Extract and scan all images in a Helm chart

**Parameters:**
```yaml
chart_path: string (required)
values_file: string
scanner: string
severity_threshold: string
find_alternatives: bool     # Also find safer versions (default: false)
```

**Output:**
```yaml
chart_name: "myapp"
chart_version: "1.2.3"
total_images: 3
vulnerable_images: 2

summary:
  critical: 5
  high: 12
  medium: 30
  low: 45

results:
  - image: "myapp:v1.2.3"
    container: "main"
    vulnerable: true
    total_cves: 12
    by_severity:
      critical: 2
      high: 5
      medium: 3
      low: 2
    safest_alternative:  # If find_alternatives=true
      version: "myapp:v1.2.5"
      total_cves: 5
      improvement: "2 critical, 3 high fewer"
  
  - image: "envoy:v1.28.0"
    container: "proxy"
    vulnerable: true
    total_cves: 50
    by_severity:
      critical: 3
      high: 7
      medium: 25
      low: 15
    safest_alternative:
      version: "envoy:v1.28.2"
      total_cves: 20
      improvement: "3 critical, 5 high fewer"
  
  - image: "busybox:1.36"
    container: "init"
    vulnerable: false
    total_cves: 0
```

**Use Case:**
```yaml
- name: scan-helm-chart
  type: helm.scan_all
  with:
    chart_path: "/charts/myapp"
    values_file: "values.prod.yaml"
    find_alternatives: true
    severity_threshold: "HIGH"
```

---

## Scanner Support

### Grype (Default) ⭐

**Why Default:**
- Fast and efficient
- Open source, no cost
- Developers already familiar with it
- Good CLI and JSON output
- Regular vulnerability DB updates

**Configuration:**
```yaml
scanner:
  default: "grype"
  
  grype:
    enabled: true
    db_path: "/var/lib/grype/db"
    update_interval: "24h"
    cache_results: true
    cache_ttl: "1h"
```

**CLI Usage:**
```bash
# Scan image
grype nginx:1.25.0 -o json

# Update DB
grype db update

# Check DB status
grype db status
```

**Output Format:**
```json
{
  "matches": [
    {
      "vulnerability": {
        "id": "CVE-2023-1234",
        "severity": "Critical",
        "cvss": [{"score": 9.8}]
      },
      "artifact": {
        "name": "openssl",
        "version": "1.1.1t"
      },
      "relatedVulnerabilities": [{
        "id": "CVE-2023-1234",
        "fixedInVersions": ["1.1.1w"]
      }]
    }
  ]
}
```

---

### JFrog Xray ⭐⭐

**Why Include:**
- Already integrated with your Artifactory
- **No scanning needed** - results already available!
- Comprehensive reports
- Policy enforcement built-in
- License scanning included

**Configuration:**
```yaml
scanner:
  xray:
    enabled: true
    url: "https://your-company.jfrog.io/xray"
    credentials:
      secret_ref:
        name: "xray-token"
        namespace: "opscontrolroom-system"
        key: "token"
      env_var: "XRAY_TOKEN"  # Fallback for local dev
```

**API Usage:**
```bash
# Query scan results (no actual scanning)
GET /api/v1/summary/artifact?path=docker://your-company.jfrog.io/myapp:v1.2.3

# Response
{
  "artifacts": [{
    "general": {
      "component_id": "docker://myapp:v1.2.3"
    },
    "issues": [{
      "issue_id": "CVE-2023-1234",
      "severity": "Critical",
      "summary": "Buffer overflow",
      "component": "openssl:1.1.1t"
    }]
  }]
}
```

**Key Advantage:** If images are in Artifactory, Xray already scanned them. Just query the results!

---

### Trivy (Optional)

**Why Optional:**
- Similar capabilities to Grype
- No compelling reason to use both
- Can enable if team prefers it

**Configuration:**
```yaml
scanner:
  trivy:
    enabled: false  # Optional
    db_path: "/var/lib/trivy/db"
    update_interval: "24h"
```

---

### Smart Scanner Selection

**Automatic Selection Logic:**

```
1. Is image from Artifactory (*.jfrog.io)?
   └─ YES → Use Xray (results already available)
   └─ NO → Continue

2. Step has scanner override parameter?
   └─ YES → Use specified scanner
   └─ NO → Continue

3. Policy matches image pattern?
   └─ YES → Use policy scanner
   └─ NO → Use default scanner (Grype)
```

**Policy Configuration:**
```yaml
scanner_policies:
  - pattern: "*.jfrog.io/*"
    scanner: "xray"
  
  - pattern: "mycompany.azurecr.io/*"
    scanner: "grype"
  
  - pattern: "*"
    scanner: "grype"
```

**Examples:**
```yaml
# Auto-select Xray (Artifactory image)
- type: image.scan
  with:
    image: "your-company.jfrog.io/myapp:v1.2.3"
    # scanner not specified → auto-selects Xray

# Override to Grype
- type: image.scan
  with:
    image: "your-company.jfrog.io/myapp:v1.2.3"
    scanner: "grype"  # Explicit override

# Default to Grype (non-Artifactory)
- type: image.scan
  with:
    image: "docker.io/nginx:1.25.0"
    # scanner not specified → uses default (Grype)
```

---

## Architecture

### Internal Components

```
image-scanner-executor/
├── cmd/
│   └── image-scanner-executor/
│       └── main.go              # gRPC server
├── internal/
│   ├── service/
│   │   ├── executor.go          # Implements Executor gRPC service
│   │   └── health.go            # Health checks
│   ├── scanner/
│   │   ├── interface.go         # Scanner abstraction
│   │   ├── grype.go             # Grype implementation
│   │   ├── trivy.go             # Trivy implementation
│   │   ├── xray.go              # Xray implementation
│   │   └── selector.go          # Smart scanner selection
│   ├── helm/
│   │   └── parser.go            # Helm chart image extraction
│   ├── registry/
│   │   └── auth.go              # Registry authentication
│   └── config/
│       └── config.go            # Configuration management
├── Dockerfile
└── go.mod
```

### Scanner Interface

```go
// Scanner abstraction
type VulnerabilityScanner interface {
    Name() string
    Scan(ctx context.Context, image string) (ScanResult, error)
    IsAvailable() bool
    Configure(config ScannerConfig) error
}

// Implementations
type GrypeScanner struct { /* ... */ }
type TrivyScanner struct { /* ... */ }
type XrayScanner struct { /* ... */ }
```

---

## Configuration

### Complete Configuration File

```yaml
# config/image-scanner.yaml

scanner:
  # Default scanner
  default: "grype"
  
  # Grype configuration
  grype:
    enabled: true
    db_path: "/var/lib/grype/db"
    update_interval: "24h"
    update_on_startup: false  # Don't block startup
    cache_results: true
    cache_ttl: "1h"
  
  # Trivy configuration (optional)
  trivy:
    enabled: false
    db_path: "/var/lib/trivy/db"
    update_interval: "24h"
  
  # Xray configuration
  xray:
    enabled: true
    url: "https://your-company.jfrog.io/xray"
    credentials:
      secret_ref:
        name: "xray-token"
        namespace: "opscontrolroom-system"
        key: "token"
      env_var: "XRAY_TOKEN"

# Scanner selection policies
scanner_policies:
  - pattern: "*.jfrog.io/*"
    scanner: "xray"
  
  - pattern: "your-company.azurecr.io/*"
    scanner: "grype"
  
  - pattern: "*"
    scanner: "grype"

# Registry authentication
registries:
  - name: "artifactory"
    url: "your-company.jfrog.io"
    credentials:
      secret_ref:
        name: "artifactory-creds"
        namespace: "opscontrolroom-system"
        key: "config.json"
  
  - name: "acr"
    url: "mycompany.azurecr.io"
    credentials:
      secret_ref:
        name: "acr-creds"
        namespace: "opscontrolroom-system"
        key: "config.json"
  
  - name: "dockerhub"
    url: "registry-1.docker.io"
    credentials:
      secret_ref:
        name: "dockerhub-creds"
        namespace: "opscontrolroom-system"
        key: "config.json"

# Scanning behavior
scanning:
  parallel_scans: 5          # Concurrent scans in batch mode
  timeout_seconds: 300       # Per-image scan timeout
  retry_on_failure: true
  max_retries: 3
  
# Version finding
version_finding:
  max_versions_to_check: 10
  default_constraint: "~MAJOR.MINOR"  # Stay within minor version
```

### Environment Variable Overrides

```bash
# Scanner selection
SCANNER_DEFAULT=grype

# Scanner enable/disable
GRYPE_ENABLED=true
TRIVY_ENABLED=false
XRAY_ENABLED=true

# Paths
GRYPE_DB_PATH=/var/lib/grype/db
TRIVY_DB_PATH=/var/lib/trivy/db

# Xray
XRAY_URL=https://your-company.jfrog.io/xray
XRAY_TOKEN=your-token-here

# Behavior
PARALLEL_SCANS=5
SCAN_TIMEOUT_SECONDS=300
```

---

## Implementation Tasks

### Phase 1: Core Scanning (Week 1)

**Objective:** Basic image scanning with Grype

**Tasks:**

1. **Project Setup**
   - Create repository structure
   - Initialize go.mod with dependencies
   - Add ocr-executor-proto dependency
   - Setup CI/CD (GitHub Actions or GitLab CI)

2. **Scanner Interface**
   - Define `VulnerabilityScanner` interface
   - Create `ScanResult` types
   - Implement scanner selector logic

3. **Grype Integration**
   - Implement `GrypeScanner`
   - Execute Grype CLI
   - Parse JSON output
   - Map to `ScanResult` format
   - DB update mechanism

4. **gRPC Service**
   - Implement `Executor` service
   - Handle `image.scan` step type
   - Handle `image.scan_batch` step type
   - Error handling and logging

5. **Testing**
   - Unit tests for Grype parser
   - Unit tests for scanner selector
   - Integration test with real images
   - Mock tests for gRPC service

**Acceptance Criteria:**
- Can scan individual images with Grype
- Can scan batch of images in parallel
- Returns structured vulnerability data
- Tests pass (>80% coverage)

---

### Phase 2: Multi-Scanner + Comparison (Week 2)

**Objective:** Add Xray, Trivy, and comparison logic

**Tasks:**

1. **Xray Integration**
   - Implement `XrayScanner`
   - HTTP client for Xray API
   - Authentication handling
   - Parse Xray response format
   - Map to `ScanResult`

2. **Trivy Integration (Optional)**
   - Implement `TrivyScanner`
   - Execute Trivy CLI
   - Parse JSON output

3. **Smart Scanner Selection**
   - Implement policy matching
   - Artifactory image detection
   - Override handling
   - Scanner availability checking

4. **Image Comparison**
   - Implement `image.compare` step type
   - Verdict calculation logic
   - CVE delta computation
   - Recommendation generation

5. **Configuration Loader**
   - Load scanner config from file
   - Environment variable overrides
   - Validation logic

**Acceptance Criteria:**
- Xray works for Artifactory images
- Trivy works (if enabled)
- Auto-selection chooses correct scanner
- Comparison correctly identifies SAFER/WORSE/EQUAL
- Configuration loads properly

---

### Phase 3: Helm + Version Finding (Week 3)

**Objective:** Helm chart support and finding safest versions

**Tasks:**

1. **Helm Integration**
   - Execute `helm template`
   - Parse rendered YAML
   - Extract container images
   - Extract init container images
   - Handle values overrides

2. **Step Types**
   - Implement `helm.extract_images`
   - Implement `helm.scan_all`
   - Batch scan extracted images
   - Find alternatives for vulnerable images

3. **Version Finding**
   - Implement `image.find_safest`
   - Query registry for available tags
   - Filter by version constraint
   - Scan candidate versions
   - Identify safest version

4. **Registry Integration**
   - Docker registry API client
   - List tags for an image
   - Authentication handling
   - Rate limiting

**Acceptance Criteria:**
- Can extract images from Helm charts
- Can scan all images in a chart
- Can find safest version within constraints
- Registry queries work correctly

---

### Phase 4: Production Ready (Week 4)

**Objective:** Docker image, deployment, monitoring

**Tasks:**

1. **Docker Image**
   - Multi-stage Dockerfile
   - Install Grype
   - Install Trivy (optional)
   - Install Helm
   - Optimize image size

2. **Kubernetes Deployment**
   - Deployment manifest
   - Service manifest
   - ConfigMap for config
   - Secret templates
   - Resource limits
   - Health probes

3. **Monitoring**
   - Prometheus metrics
   - Structured logging
   - Health check endpoint
   - Scanner DB status endpoint

4. **Documentation**
   - README with quickstart
   - Configuration guide
   - Troubleshooting guide
   - API documentation

**Acceptance Criteria:**
- Docker image builds successfully
- Deploys to K8s cluster
- Health checks pass
- Metrics exported
- Documentation complete

---

## Deployment

### Dockerfile

```dockerfile
# Multi-stage build
FROM golang:1.21-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -o image-scanner-executor cmd/image-scanner-executor/main.go

# Runtime image
FROM alpine:latest

# Install dependencies
RUN apk add --no-cache ca-certificates curl bash

# Install Grype
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Install Trivy (optional)
# RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Install Helm
RUN curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

WORKDIR /app
COPY --from=builder /app/image-scanner-executor .

# Create directory for scanner DBs
RUN mkdir -p /var/lib/grype/db /var/lib/trivy/db

USER nobody
EXPOSE 50051

CMD ["./image-scanner-executor"]
```

### Kubernetes Manifests

```yaml
# deploy/k8s/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: image-scanner-executor
  namespace: opscontrolroom-system
spec:
  replicas: 2
  selector:
    matchLabels:
      app: image-scanner-executor
  template:
    metadata:
      labels:
        app: image-scanner-executor
    spec:
      serviceAccountName: image-scanner-executor
      containers:
      - name: executor
        image: your-registry/image-scanner-executor:latest
        ports:
        - containerPort: 50051
          name: grpc
        env:
        - name: SCANNER_DEFAULT
          value: "grype"
        - name: GRYPE_DB_PATH
          value: "/var/lib/grype/db"
        - name: XRAY_URL
          value: "https://your-company.jfrog.io/xray"
        - name: XRAY_TOKEN
          valueFrom:
            secretKeyRef:
              name: xray-credentials
              key: token
        volumeMounts:
        - name: grype-db
          mountPath: /var/lib/grype/db
        - name: config
          mountPath: /etc/image-scanner
        resources:
          requests:
            memory: "256Mi"
            cpu: "200m"
          limits:
            memory: "1Gi"
            cpu: "1000m"
        livenessProbe:
          exec:
            command: ["/bin/sh", "-c", "nc -z localhost 50051"]
          initialDelaySeconds: 30
          periodSeconds: 10
        readinessProbe:
          exec:
            command: ["/bin/sh", "-c", "nc -z localhost 50051"]
          initialDelaySeconds: 10
          periodSeconds: 5
      volumes:
      - name: grype-db
        emptyDir: {}
      - name: config
        configMap:
          name: image-scanner-config
---
apiVersion: v1
kind: Service
metadata:
  name: image-scanner-executor
  namespace: opscontrolroom-system
spec:
  type: ClusterIP
  ports:
  - port: 50051
    targetPort: 50051
    name: grpc
  selector:
    app: image-scanner-executor
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: image-scanner-executor
  namespace: opscontrolroom-system
```

---

## Testing

### Unit Tests

```bash
# Test scanner implementations
go test ./internal/scanner/... -v

# Test with coverage
go test ./internal/scanner/... -coverprofile=coverage.out
go tool cover -html=coverage.out

# Target: >80% coverage
```

### Integration Tests

```bash
# Test with real Grype
export GRYPE_DB_PATH=/tmp/grype-test
go test -tags=integration ./internal/scanner/grype/... -v

# Test with real Xray
export XRAY_URL=https://test.jfrog.io/xray
export XRAY_TOKEN=test-token
go test -tags=integration ./internal/scanner/xray/... -v
```

### Manual Testing

```bash
# Build and run
go build -o image-scanner cmd/image-scanner-executor/main.go
./image-scanner

# Test with grpcurl
grpcurl -plaintext localhost:50051 executor.v1.Executor/Describe

grpcurl -plaintext -d '{
  "step_type": "image.scan",
  "parameters": {
    "image": "nginx:1.25.0"
  }
}' localhost:50051 executor.v1.Executor/Execute
```

---

## Monitoring

### Prometheus Metrics

```go
// metrics.go
var (
    scansTotal = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "image_scans_total",
            Help: "Total number of image scans",
        },
        []string{"scanner", "severity", "outcome"},
    )
    
    scanDuration = prometheus.NewHistogramVec(
        prometheus.HistogramOpts{
            Name:    "image_scan_duration_seconds",
            Help:    "Duration of image scans",
            Buckets: prometheus.ExponentialBuckets(1, 2, 10), // 1s to ~1000s
        },
        []string{"scanner"},
    )
    
    cvesFound = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "image_cves_found_total",
            Help: "Total CVEs found by severity",
        },
        []string{"severity", "scanner"},
    )
    
    scannerAvailable = prometheus.NewGaugeVec(
        prometheus.GaugeOpts{
            Name: "scanner_available",
            Help: "Scanner availability (1=available, 0=unavailable)",
        },
        []string{"scanner"},
    )
    
    scannerDBAge = prometheus.NewGaugeVec(
        prometheus.GaugeOpts{
            Name: "scanner_db_age_hours",
            Help: "Age of scanner vulnerability database in hours",
        },
        []string{"scanner"},
    )
)
```

### Structured Logging

```go
log.Info().
    Str("image", image).
    Str("scanner", scanner).
    Int("cves_found", totalCVEs).
    Int("critical", critical).
    Int("high", high).
    Dur("duration", duration).
    Msg("Image scan completed")
```

---

## Success Criteria

**Functional:**
- ✅ Can scan images with Grype, Trivy, Xray
- ✅ Smart scanner selection works
- ✅ Batch scanning is efficient
- ✅ Version comparison accurate
- ✅ Helm chart parsing works
- ✅ Find safest version works

**Non-Functional:**
- ✅ Single image scan: <10s
- ✅ Batch scan (50 images): <60s
- ✅ Scanner uptime: >99%
- ✅ Code coverage: >80%
- ✅ Documentation complete

**Production:**
- ✅ Deployed to K8s
- ✅ Metrics exported
- ✅ Integrated with OCR
- ✅ Used in real runbooks

---

**End of Image Scanner Executor Design**
