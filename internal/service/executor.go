package service

import (
	"context"
	"fmt"
	"sync"
	"time"

	executorv1 "github.com/rakeshavasarala/ocr-executor-proto/gen/go/proto/executor/v1"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"

	"image-scanner-executor/internal/config"
	"image-scanner-executor/internal/helm"
	"image-scanner-executor/internal/registry"
	"image-scanner-executor/internal/scanner"
)

const (
	version = "0.1.0"
	name    = "image-scanner-executor"
)

// Executor implements the Executor gRPC service.
type Executor struct {
	executorv1.UnimplementedExecutorServer
	cfg         *config.Config
	selector    *scanner.Selector
	regClient   *registry.Client
}

// NewExecutor creates a new Executor service.
func NewExecutor(cfg *config.Config, sel *scanner.Selector, regClient *registry.Client) *Executor {
	if regClient == nil {
		regClient = registry.NewClient(nil)
	}
	return &Executor{
		cfg:       cfg,
		selector:  sel,
		regClient: regClient,
	}
}

// Execute runs a step and returns the result.
func (e *Executor) Execute(ctx context.Context, req *executorv1.ExecuteRequest) (*executorv1.ExecuteResponse, error) {
	start := time.Now()
	timeout := e.cfg.GetTimeoutSeconds()
	if req.Timeout != nil && req.Timeout.AsDuration() > 0 {
		timeout = int(req.Timeout.AsDuration().Seconds())
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	switch req.StepType {
	case "image.scan":
		return e.executeImageScan(ctx, req, start)
	case "image.scan_batch":
		return e.executeImageScanBatch(ctx, req, start)
	case "image.compare":
		return e.executeImageCompare(ctx, req, start)
	case "image.find_safest":
		return e.executeFindSafest(ctx, req, start)
	case "helm.extract_images":
		return e.executeHelmExtractImages(ctx, req, start)
	case "helm.scan_all":
		return e.executeHelmScanAll(ctx, req, start)
	default:
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    fmt.Sprintf("unsupported step type: %s", req.StepType),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}
}

// ExecuteStream is not implemented; use Execute for short steps.
func (e *Executor) ExecuteStream(req *executorv1.ExecuteRequest, stream executorv1.Executor_ExecuteStreamServer) error {
	return fmt.Errorf("streaming not implemented for step type %s", req.StepType)
}

// Describe returns executor metadata and supported step types.
func (e *Executor) Describe(ctx context.Context, req *executorv1.DescribeRequest) (*executorv1.DescribeResponse, error) {
	stepTypes := []*executorv1.StepTypeCapability{
		{
			Type:                 "image.scan",
			SupportsStreaming:     false,
			TypicalDuration:      durationpb.New(10 * time.Second),
			Description:          "Scan a single container image for vulnerabilities",
			RequiredParameters:   []string{"image"},
			OptionalParameters:   []string{"scanner", "severity_threshold", "registry_credentials"},
		},
		{
			Type:                 "image.scan_batch",
			SupportsStreaming:     false,
			TypicalDuration:      durationpb.New(60 * time.Second),
			Description:          "Scan multiple container images in parallel",
			RequiredParameters:   []string{"images"},
			OptionalParameters:   []string{"scanner", "parallel", "severity_threshold"},
		},
		{
			Type:                 "image.compare",
			SupportsStreaming:     false,
			TypicalDuration:      durationpb.New(20 * time.Second),
			Description:          "Compare security posture of two image versions",
			RequiredParameters:   []string{"current_image", "new_image"},
			OptionalParameters:   []string{"scanner"},
		},
		{
			Type:                 "image.find_safest",
			SupportsStreaming:     false,
			TypicalDuration:      durationpb.New(120 * time.Second),
			Description:          "Find the safest available version within version constraints",
			RequiredParameters:   []string{"image_base", "current_version"},
			OptionalParameters:   []string{"version_constraint", "max_versions_to_check", "registry", "scanner"},
		},
		{
			Type:                 "helm.extract_images",
			SupportsStreaming:     false,
			TypicalDuration:      durationpb.New(10 * time.Second),
			Description:          "Extract all container images from a Helm chart",
			RequiredParameters:   []string{"chart_path"},
			OptionalParameters:   []string{"chart_url", "values_file", "values", "release_name", "namespace"},
		},
		{
			Type:                 "helm.scan_all",
			SupportsStreaming:     false,
			TypicalDuration:      durationpb.New(90 * time.Second),
			Description:          "Extract and scan all images in a Helm chart",
			RequiredParameters:   []string{"chart_path"},
			OptionalParameters:   []string{"values_file", "scanner", "severity_threshold", "find_alternatives"},
		},
	}

	return &executorv1.DescribeResponse{
		Name:      name,
		Version:   version,
		StepTypes: stepTypes,
		Metadata:  map[string]string{},
	}, nil
}

// Health returns health status.
func (e *Executor) Health(ctx context.Context, req *executorv1.HealthRequest) (*executorv1.HealthResponse, error) {
	return &executorv1.HealthResponse{
		Status: executorv1.HealthResponse_STATUS_SERVING,
	}, nil
}

func paramsToMap(params *structpb.Struct) map[string]interface{} {
	if params == nil {
		return map[string]interface{}{}
	}
	return params.AsMap()
}

func (e *Executor) executeImageScan(ctx context.Context, req *executorv1.ExecuteRequest, start time.Time) (*executorv1.ExecuteResponse, error) {
	pm := paramsToMap(req.Parameters)

	image, _ := getString(pm, "image")
	if image == "" {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    "missing required parameter: image",
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	scannerOverride, _ := getString(pm, "scanner")
	sc := e.selector.Select(image, scannerOverride)
	if sc == nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    "no available scanner",
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	result, err := sc.Scan(ctx, image)
	if err != nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    err.Error(),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	output, err := scanResultToStruct(result)
	if err != nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    err.Error(),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	return &executorv1.ExecuteResponse{
		Status:   executorv1.ExecuteResponse_STATUS_SUCCEEDED,
		Output:   output,
		Duration: durationpb.New(time.Since(start)),
	}, nil
}

func (e *Executor) executeImageScanBatch(ctx context.Context, req *executorv1.ExecuteRequest, start time.Time) (*executorv1.ExecuteResponse, error) {
	pm := paramsToMap(req.Parameters)

	images, err := getStringSlice(pm, "images")
	if err != nil || len(images) == 0 {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    "missing or invalid required parameter: images",
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	// Deduplicate
	seen := make(map[string]bool)
	unique := make([]string, 0, len(images))
	for _, img := range images {
		if img != "" && !seen[img] {
			seen[img] = true
			unique = append(unique, img)
		}
	}

	scannerOverride, _ := getString(pm, "scanner")
	parallel := e.cfg.GetParallelScans()
	if p, ok := getInt(pm, "parallel"); ok && p > 0 && p <= 10 {
		parallel = p
	}

	type scanJob struct {
		image string
		idx  int
	}
	type scanResult struct {
		idx int
		res scanner.ScanResult
		err error
	}

	jobs := make(chan scanJob, len(unique))
	results := make(chan scanResult, len(unique))

	var wg sync.WaitGroup
	for w := 0; w < parallel && w < len(unique); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				sc := e.selector.Select(j.image, scannerOverride)
				if sc == nil {
					results <- scanResult{idx: j.idx, err: fmt.Errorf("no scanner")}
					continue
				}
				res, err := sc.Scan(ctx, j.image)
				results <- scanResult{idx: j.idx, res: res, err: err}
			}
		}()
	}

	for i, img := range unique {
		jobs <- scanJob{image: img, idx: i}
	}
	close(jobs)
	wg.Wait()
	close(results)

	// Collect results in order
	ordered := make([]scanner.ScanResult, len(unique))
	for r := range results {
		if r.err != nil {
			return &executorv1.ExecuteResponse{
				Status:   executorv1.ExecuteResponse_STATUS_FAILED,
				Error:    r.err.Error(),
				Duration: durationpb.New(time.Since(start)),
			}, nil
		}
		ordered[r.idx] = r.res
	}

	// Build batch output
	summary := struct {
		Vulnerable int `json:"vulnerable"`
		Clean      int `json:"clean"`
		Critical   int `json:"critical"`
		High       int `json:"high"`
		Medium     int `json:"medium"`
		Low        int `json:"low"`
	}{}
	resultsList := make([]map[string]interface{}, len(ordered))
	scannerUsed := ""

	for i, r := range ordered {
		if scannerUsed == "" {
			scannerUsed = r.ScannerUsed
		}
		if r.IsVulnerable() {
			summary.Vulnerable++
		} else {
			summary.Clean++
		}
		summary.Critical += r.BySeverity.Critical
		summary.High += r.BySeverity.High
		summary.Medium += r.BySeverity.Medium
		summary.Low += r.BySeverity.Low

		resultsList[i] = map[string]interface{}{
			"image":       r.Image,
			"vulnerable":  r.IsVulnerable(),
			"total_cves":  r.TotalCVEs,
			"by_severity": map[string]int{
				"critical": r.BySeverity.Critical,
				"high":     r.BySeverity.High,
				"medium":   r.BySeverity.Medium,
				"low":      r.BySeverity.Low,
			},
		}
	}

	output := map[string]interface{}{
		"total_scanned":        len(unique),
		"scan_duration_seconds": int(time.Since(start).Seconds()),
		"scanner_used":         scannerUsed,
		"summary":              summary,
		"results":              resultsList,
	}

	outStruct, err := structpb.NewStruct(output)
	if err != nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    err.Error(),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	return &executorv1.ExecuteResponse{
		Status:   executorv1.ExecuteResponse_STATUS_SUCCEEDED,
		Output:   outStruct,
		Duration: durationpb.New(time.Since(start)),
	}, nil
}

func (e *Executor) executeImageCompare(ctx context.Context, req *executorv1.ExecuteRequest, start time.Time) (*executorv1.ExecuteResponse, error) {
	pm := paramsToMap(req.Parameters)

	currentImage, _ := getString(pm, "current_image")
	newImage, _ := getString(pm, "new_image")
	if currentImage == "" || newImage == "" {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    "missing required parameters: current_image, new_image",
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	scannerOverride, _ := getString(pm, "scanner")
	result, err := Compare(ctx, e.selector, currentImage, newImage, scannerOverride)
	if err != nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    err.Error(),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	output := map[string]interface{}{
		"verdict":        string(result.Verdict),
		"recommendation":  string(result.Recommendation),
		"scanner_used":   result.ScannerUsed,
		"current": map[string]interface{}{
			"image":       result.Current.Image,
			"total_cves":  result.Current.TotalCVEs,
			"critical":    result.Current.BySeverity.Critical,
			"high":        result.Current.BySeverity.High,
			"medium":      result.Current.BySeverity.Medium,
			"low":         result.Current.BySeverity.Low,
		},
		"new": map[string]interface{}{
			"image":       result.New.Image,
			"total_cves":  result.New.TotalCVEs,
			"critical":    result.New.BySeverity.Critical,
			"high":        result.New.BySeverity.High,
			"medium":      result.New.BySeverity.Medium,
			"low":         result.New.BySeverity.Low,
		},
		"improvement": map[string]int{
			"critical": result.Improvement.Critical,
			"high":     result.Improvement.High,
			"medium":   result.Improvement.Medium,
			"low":      result.Improvement.Low,
			"total":    result.Improvement.Total,
		},
	}

	outStruct, err := structpb.NewStruct(output)
	if err != nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    err.Error(),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	return &executorv1.ExecuteResponse{
		Status:   executorv1.ExecuteResponse_STATUS_SUCCEEDED,
		Output:   outStruct,
		Duration: durationpb.New(time.Since(start)),
	}, nil
}

func (e *Executor) executeFindSafest(ctx context.Context, req *executorv1.ExecuteRequest, start time.Time) (*executorv1.ExecuteResponse, error) {
	pm := paramsToMap(req.Parameters)

	imageBase, _ := getString(pm, "image_base")
	currentVersion, _ := getString(pm, "current_version")
	if imageBase == "" || currentVersion == "" {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    "missing required parameters: image_base, current_version",
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	opts := FindSafestOptions{
		ImageBase:          imageBase,
		CurrentVersion:     currentVersion,
		VersionConstraint:  ParseConstraint(getStringOr(pm, "version_constraint", "")),
		MaxVersionsToCheck: e.cfg.VersionFinding.MaxVersionsToCheck,
		ScannerOverride:    getStringOr(pm, "scanner", ""),
	}
	if m, ok := getInt(pm, "max_versions_to_check"); ok && m > 0 {
		opts.MaxVersionsToCheck = m
	}
	if r, ok := getString(pm, "registry"); ok {
		opts.Registry = r
	}

	result, err := FindSafest(ctx, e.selector, e.regClient, opts)
	if err != nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    err.Error(),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	output := map[string]interface{}{
		"current": map[string]interface{}{
			"version":     currentVersion,
			"total_cves":  result.Current.TotalCVEs,
			"critical":    result.Current.BySeverity.Critical,
			"high":        result.Current.BySeverity.High,
		},
		"candidates_checked":   result.CandidatesChecked,
		"versions_evaluated":   result.VersionsEvaluated,
		"recommendation":       result.Recommendation,
	}
	if result.Safest != nil {
		output["safest"] = map[string]interface{}{
			"version":     result.SafestVersion,
			"total_cves":  result.Safest.TotalCVEs,
			"critical":    result.Safest.BySeverity.Critical,
			"high":        result.Safest.BySeverity.High,
			"improvement": result.Current.TotalCVEs - result.Safest.TotalCVEs,
		}
	}

	outStruct, _ := structpb.NewStruct(output)
	return &executorv1.ExecuteResponse{
		Status:   executorv1.ExecuteResponse_STATUS_SUCCEEDED,
		Output:   outStruct,
		Duration: durationpb.New(time.Since(start)),
	}, nil
}

func (e *Executor) executeHelmExtractImages(ctx context.Context, req *executorv1.ExecuteRequest, start time.Time) (*executorv1.ExecuteResponse, error) {
	pm := paramsToMap(req.Parameters)

	chartPath, _ := getString(pm, "chart_path")
	if chartPath == "" {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    "missing required parameter: chart_path",
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	opts := helm.ExtractOptions{
		ChartPath:   chartPath,
		ValuesFile:  getStringOr(pm, "values_file", ""),
		ReleaseName: getStringOr(pm, "release_name", "release"),
		Namespace:   getStringOr(pm, "namespace", "default"),
	}

	result, err := helm.ExtractImages(opts)
	if err != nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    err.Error(),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	images := make([]map[string]interface{}, len(result.Images))
	for i, img := range result.Images {
		images[i] = map[string]interface{}{
			"name":             img.Name,
			"image":            img.Image,
			"container":        img.Container,
			"chart_path":       img.ChartPath,
			"image_pull_policy": img.ImagePullPolicy,
		}
	}

	output := map[string]interface{}{
		"chart_name":   result.ChartName,
		"chart_version": result.ChartVersion,
		"total_images": result.TotalImages,
		"images":       images,
	}

	outStruct, _ := structpb.NewStruct(output)
	return &executorv1.ExecuteResponse{
		Status:   executorv1.ExecuteResponse_STATUS_SUCCEEDED,
		Output:   outStruct,
		Duration: durationpb.New(time.Since(start)),
	}, nil
}

func (e *Executor) executeHelmScanAll(ctx context.Context, req *executorv1.ExecuteRequest, start time.Time) (*executorv1.ExecuteResponse, error) {
	pm := paramsToMap(req.Parameters)

	chartPath, _ := getString(pm, "chart_path")
	if chartPath == "" {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    "missing required parameter: chart_path",
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	opts := helm.ExtractOptions{
		ChartPath:   chartPath,
		ValuesFile:  getStringOr(pm, "values_file", ""),
		ReleaseName: getStringOr(pm, "release_name", "release"),
		Namespace:   getStringOr(pm, "namespace", "default"),
	}

	extractResult, err := helm.ExtractImages(opts)
	if err != nil {
		return &executorv1.ExecuteResponse{
			Status:   executorv1.ExecuteResponse_STATUS_FAILED,
			Error:    err.Error(),
			Duration: durationpb.New(time.Since(start)),
		}, nil
	}

	// Dedupe images for scanning
	seen := make(map[string]bool)
	uniqueImages := make([]string, 0)
	for _, img := range extractResult.Images {
		if !seen[img.Image] {
			seen[img.Image] = true
			uniqueImages = append(uniqueImages, img.Image)
		}
	}

	scannerOverride, _ := getString(pm, "scanner")
	parallel := e.cfg.GetParallelScans()

	type scanResult struct {
		image string
		res   scanner.ScanResult
		err   error
	}
	results := make([]scanResult, len(uniqueImages))
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallel)
	for i, img := range uniqueImages {
		wg.Add(1)
		go func(idx int, image string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sc := e.selector.Select(image, scannerOverride)
			if sc == nil {
				results[idx] = scanResult{image: image, err: fmt.Errorf("no scanner")}
				return
			}
			res, err := sc.Scan(ctx, image)
			results[idx] = scanResult{image: image, res: res, err: err}
		}(i, img)
	}
	wg.Wait()

	// Build image->result map
	scanMap := make(map[string]scanner.ScanResult)
	for _, r := range results {
		if r.err == nil {
			scanMap[r.image] = r.res
		}
	}

	// Build output with container info
	summary := struct {
		Critical int `json:"critical"`
		High     int `json:"high"`
		Medium   int `json:"medium"`
		Low      int `json:"low"`
	}{}
	resultsList := make([]map[string]interface{}, 0, len(extractResult.Images))
	vulnerableCount := 0

	for _, img := range extractResult.Images {
		res, ok := scanMap[img.Image]
		if !ok {
			continue
		}
		if res.IsVulnerable() {
			vulnerableCount++
		}
		summary.Critical += res.BySeverity.Critical
		summary.High += res.BySeverity.High
		summary.Medium += res.BySeverity.Medium
		summary.Low += res.BySeverity.Low

		item := map[string]interface{}{
			"image":       img.Image,
			"container":   img.Container,
			"vulnerable":  res.IsVulnerable(),
			"total_cves":  res.TotalCVEs,
			"by_severity": map[string]int{
				"critical": res.BySeverity.Critical,
				"high":     res.BySeverity.High,
				"medium":   res.BySeverity.Medium,
				"low":      res.BySeverity.Low,
			},
		}
		resultsList = append(resultsList, item)
	}

	output := map[string]interface{}{
		"chart_name":        extractResult.ChartName,
		"chart_version":     extractResult.ChartVersion,
		"total_images":      len(extractResult.Images),
		"vulnerable_images": vulnerableCount,
		"summary":           summary,
		"results":           resultsList,
	}

	outStruct, _ := structpb.NewStruct(output)
	return &executorv1.ExecuteResponse{
		Status:   executorv1.ExecuteResponse_STATUS_SUCCEEDED,
		Output:   outStruct,
		Duration: durationpb.New(time.Since(start)),
	}, nil
}

func getStringOr(m map[string]interface{}, key, def string) string {
	s, ok := getString(m, key)
	if !ok {
		return def
	}
	return s
}

func getString(m map[string]interface{}, key string) (string, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func getInt(m map[string]interface{}, key string) (int, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	default:
		return 0, false
	}
}

func getStringSlice(m map[string]interface{}, key string) ([]string, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, fmt.Errorf("missing key %s", key)
	}
	sl, ok := v.([]interface{})
	if !ok {
		return nil, fmt.Errorf("%s is not a slice", key)
	}
	out := make([]string, 0, len(sl))
	for _, item := range sl {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out, nil
}

func scanResultToStruct(r scanner.ScanResult) (*structpb.Struct, error) {
	cves := make([]map[string]interface{}, len(r.CVEs))
	for i, c := range r.CVEs {
		cves[i] = map[string]interface{}{
			"id":          c.ID,
			"severity":    string(c.Severity),
			"package":     c.Package,
			"version":     c.Version,
			"fixed_in":    c.FixedIn,
			"description": c.Description,
			"cvss_score":  c.CVSSScore,
		}
	}
	m := map[string]interface{}{
		"image":          r.Image,
		"scanner_used":   r.ScannerUsed,
		"scan_timestamp": r.ScanTimestamp.Format(time.RFC3339),
		"total_cves":     r.TotalCVEs,
		"by_severity": map[string]int{
			"critical": r.BySeverity.Critical,
			"high":     r.BySeverity.High,
			"medium":   r.BySeverity.Medium,
			"low":      r.BySeverity.Low,
		},
		"cves": cves,
	}
	return structpb.NewStruct(m)
}

// Helper to convert struct to JSON for structpb - structpb.NewStruct expects map[string]interface{}
// and handles nested structures. Our map is flat enough.

