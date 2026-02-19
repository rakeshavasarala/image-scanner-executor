package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	executorv1 "github.com/rakeshavasarala/ocr-executor-proto/gen/go/proto/executor/v1"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"

	"image-scanner-executor/internal/config"
	_ "image-scanner-executor/internal/metrics"
	"image-scanner-executor/internal/registry"
	"image-scanner-executor/internal/scanner"
	"image-scanner-executor/internal/service"
)

func main() {
	configPath := flag.String("config", "", "Path to config file")
	port := flag.Int("port", 50051, "gRPC server port")
	metricsPort := flag.Int("metrics-port", 9090, "Prometheus metrics HTTP port")
	flag.Parse()

	log.Logger = zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr}).With().Timestamp().Logger()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatal().Err(err).Msg("load config")
	}

	grype := scanner.NewGrypeScanner(cfg.Scanner.Grype.DBPath, cfg.GetTimeoutSeconds())
	var scanners []scanner.VulnerabilityScanner
	scanners = append(scanners, grype)
	if cfg.Scanner.Xray.Enabled && cfg.GetXrayToken() != "" {
		xray := scanner.NewXrayScanner(
			cfg.Scanner.Xray.URL,
			cfg.GetXrayToken(),
			time.Duration(cfg.GetTimeoutSeconds())*time.Second,
		)
		scanners = append(scanners, xray)
	}
	if cfg.Scanner.Trivy.Enabled {
		trivy := scanner.NewTrivyScanner(cfg.Scanner.Trivy.DBPath, cfg.GetTimeoutSeconds())
		scanners = append(scanners, trivy)
	}
	sel := scanner.NewSelector(cfg, scanners...)

	regConfigs := make([]registry.RegistryConfig, 0, len(cfg.Registries))
	for _, r := range cfg.Registries {
		token := ""
		if r.Credentials.EnvVar != "" {
			token = os.Getenv(r.Credentials.EnvVar)
		}
		regConfigs = append(regConfigs, registry.RegistryConfig{
			Name:  r.Name,
			URL:   r.URL,
			Token: token,
		})
	}
	regClient := registry.NewClient(regConfigs)

	exec := service.NewExecutor(cfg, sel, regClient)

	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		log.Fatal().Err(err).Msg("listen")
	}

	srv := grpc.NewServer()
	executorv1.RegisterExecutorServer(srv, exec)
	reflection.Register(srv)

	log.Info().Int("port", *port).Int("metrics_port", *metricsPort).Msg("starting image-scanner-executor")

	// Metrics server
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())
	metricsMux.HandleFunc("/health", service.HTTPHealthHandler(exec))
	metricsServer := &http.Server{Addr: fmt.Sprintf(":%d", *metricsPort), Handler: metricsMux}
	go func() {
		if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error().Err(err).Msg("metrics server")
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := srv.Serve(lis); err != nil {
			log.Error().Err(err).Msg("grpc serve")
		}
	}()

	<-ctx.Done()
	log.Info().Msg("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	metricsServer.Shutdown(shutdownCtx)
	srv.GracefulStop()
}
