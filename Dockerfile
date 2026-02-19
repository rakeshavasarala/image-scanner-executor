# Multi-stage build for image-scanner-executor
FROM golang:1.21-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o image-scanner-executor ./cmd/image-scanner-executor/

# Runtime image
FROM alpine:3.19

RUN apk add --no-cache ca-certificates curl bash

# Install Grype
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Install Helm
RUN curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

# Optional: Install Trivy (enable via build arg)
ARG INSTALL_TRIVY=false
RUN if [ "$INSTALL_TRIVY" = "true" ]; then \
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin; \
    fi

WORKDIR /app
COPY --from=builder /app/image-scanner-executor .

# Create directory for scanner DBs
RUN mkdir -p /var/lib/grype/db /var/lib/trivy/db

USER 65534:65534
EXPOSE 50051

CMD ["./image-scanner-executor"]
