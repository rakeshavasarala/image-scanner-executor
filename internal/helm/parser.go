package helm

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"
)

// ExtractedImage represents an image extracted from a Helm chart.
type ExtractedImage struct {
	Name            string `json:"name"`
	Image           string `json:"image"`
	Container       string `json:"container"`
	ChartPath       string `json:"chart_path"`
	ImagePullPolicy string `json:"image_pull_policy"`
}

// ExtractResult holds the result of extracting images from a chart.
type ExtractResult struct {
	ChartName    string           `json:"chart_name"`
	ChartVersion string           `json:"chart_version"`
	TotalImages  int              `json:"total_images"`
	Images       []ExtractedImage `json:"images"`
}

// ExtractImages runs helm template and extracts container images from the rendered YAML.
func ExtractImages(opts ExtractOptions) (ExtractResult, error) {
	releaseName := opts.ReleaseName
	if releaseName == "" {
		releaseName = "release"
	}
	namespace := opts.Namespace
	if namespace == "" {
		namespace = "default"
	}

	args := []string{
		"template", releaseName, opts.ChartPath,
		"-n", namespace,
	}
	if opts.ValuesFile != "" {
		args = append(args, "-f", opts.ValuesFile)
	}
	for k, v := range opts.Values {
		args = append(args, "--set", k+"="+v)
	}

	cmd := exec.Command("helm", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return ExtractResult{}, fmt.Errorf("helm template: %w (stderr: %s)", err, stderr.String())
	}

	return parseRenderedYAML(stdout.Bytes(), opts.ChartPath)
}

// ExtractOptions holds options for extracting images from a Helm chart.
type ExtractOptions struct {
	ChartPath   string
	ChartURL    string
	ValuesFile  string
	Values      map[string]string
	ReleaseName string
	Namespace   string
}

func parseRenderedYAML(data []byte, chartPath string) (ExtractResult, error) {
	result := ExtractResult{
		Images: []ExtractedImage{},
	}

	docs := splitYAMLDocuments(data)

	for _, doc := range docs {
		var obj map[string]interface{}
		if err := yaml.Unmarshal(doc, &obj); err != nil {
			continue
		}

		kind, _ := obj["kind"].(string)
		meta, _ := obj["metadata"].(map[string]interface{})
		spec, _ := obj["spec"].(map[string]interface{})

		sourcePath := inferSourcePath(kind, meta)

		// spec.containers
		if containers, ok := spec["containers"].([]interface{}); ok {
			for i, c := range containers {
				cont, _ := c.(map[string]interface{})
				img, policy := extractImageFromContainer(cont)
				if img != "" {
					result.Images = append(result.Images, ExtractedImage{
						Name:            getName(cont, i),
						Image:           img,
						Container:       getName(cont, i),
						ChartPath:       sourcePath,
						ImagePullPolicy: policy,
					})
				}
			}
		}

		// spec.initContainers
		if initContainers, ok := spec["initContainers"].([]interface{}); ok {
			for i, c := range initContainers {
				cont, _ := c.(map[string]interface{})
				img, policy := extractImageFromContainer(cont)
				if img != "" {
					result.Images = append(result.Images, ExtractedImage{
						Name:            getName(cont, i),
						Image:           img,
						Container:       "init-" + getName(cont, i),
						ChartPath:       sourcePath,
						ImagePullPolicy: policy,
					})
				}
			}
		}

		// spec.template.spec (for Deployment, StatefulSet, etc.)
		if template, ok := spec["template"].(map[string]interface{}); ok {
			tplSpec, _ := template["spec"].(map[string]interface{})
			if containers, ok := tplSpec["containers"].([]interface{}); ok {
				for i, c := range containers {
					cont, _ := c.(map[string]interface{})
					img, policy := extractImageFromContainer(cont)
					if img != "" {
						result.Images = append(result.Images, ExtractedImage{
							Name:            getName(cont, i),
							Image:           img,
							Container:       getName(cont, i),
							ChartPath:       sourcePath,
							ImagePullPolicy: policy,
						})
					}
				}
			}
			if initContainers, ok := tplSpec["initContainers"].([]interface{}); ok {
				for i, c := range initContainers {
					cont, _ := c.(map[string]interface{})
					img, policy := extractImageFromContainer(cont)
					if img != "" {
						result.Images = append(result.Images, ExtractedImage{
							Name:            getName(cont, i),
							Image:           img,
							Container:       "init-" + getName(cont, i),
							ChartPath:       sourcePath,
							ImagePullPolicy: policy,
						})
					}
				}
			}
		}
	}

	result.TotalImages = len(result.Images)
	if chartPath != "" {
		result.ChartName = filepath.Base(chartPath)
	}
	return result, nil
}

func splitYAMLDocuments(data []byte) [][]byte {
	var docs [][]byte
	parts := strings.Split(string(data), "\n---\n")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			docs = append(docs, []byte(p))
		}
	}
	if len(docs) == 0 && len(data) > 0 {
		docs = [][]byte{data}
	}
	return docs
}

func extractImageFromContainer(cont map[string]interface{}) (image, pullPolicy string) {
	img, _ := cont["image"].(string)
	policy, _ := cont["imagePullPolicy"].(string)
	return img, policy
}

func getName(cont map[string]interface{}, idx int) string {
	if n, ok := cont["name"].(string); ok && n != "" {
		return n
	}
	return fmt.Sprintf("container-%d", idx)
}

func inferSourcePath(kind string, meta map[string]interface{}) string {
	name, _ := meta["name"].(string)
	return fmt.Sprintf("templates/%s-%s.yaml", strings.ToLower(kind), name)
}
