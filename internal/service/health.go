package service

import (
	"context"
	"net/http"

	executorv1 "github.com/rakeshavasarala/ocr-executor-proto/gen/go/proto/executor/v1"
)

// HTTPHealthHandler returns an HTTP handler for /health that returns 200 when the service is healthy.
func HTTPHealthHandler(exec *Executor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp, err := exec.Health(context.Background(), &executorv1.HealthRequest{})
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if resp.Status != executorv1.HealthResponse_STATUS_SERVING {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	}
}
