package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Client lists tags for container images from configurable registries.
type Client struct {
	registries []RegistryConfig
	httpClient  *http.Client
}

// RegistryConfig holds registry connection details.
type RegistryConfig struct {
	Name   string
	URL    string
	Token  string
	Config map[string]string
}

// NewClient creates a registry client with the given registry configs.
func NewClient(registries []RegistryConfig) *Client {
	return &Client{
		registries: registries,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// ListTags returns available tags for the given image.
// Image can be "nginx" (Docker Hub), "myregistry.io/foo/bar", etc.
func (c *Client) ListTags(ctx context.Context, image string) ([]string, error) {
	registry, repo := parseImageRef(image)

	// Find matching registry config
	var baseURL, token string
	for _, r := range c.registries {
		if registry == "" || strings.Contains(r.URL, registry) || r.Name == registry {
			baseURL = strings.TrimSuffix(r.URL, "/")
			token = r.Token
			break
		}
	}

	// Default to Docker Hub
	if baseURL == "" {
		return c.listTagsDockerHub(ctx, image, repo)
	}

	return c.listTagsOCI(ctx, baseURL, repo, token)
}

func parseImageRef(image string) (registry, repo string) {
	parts := strings.SplitN(image, "/", 2)
	if len(parts) == 1 {
		return "", "library/" + image
	}
	if strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":") {
		return parts[0], parts[1]
	}
	return "", image
}

// listTagsOCI uses the OCI Distribution API: GET /v2/<name>/tags/list
func (c *Client) listTagsOCI(ctx context.Context, baseURL, repo, token string) ([]string, error) {
	apiURL := baseURL + "/v2/" + repo + "/tags/list"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned %d", resp.StatusCode)
	}

	var result struct {
		Tags []string `json:"tags"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return result.Tags, nil
}

// listTagsDockerHub uses Docker Hub's REST API for public images.
func (c *Client) listTagsDockerHub(ctx context.Context, image, repo string) ([]string, error) {
	if repo == "" {
		repo = "library/" + image
	}
	apiURL := "https://registry.hub.docker.com/v2/repositories/" + repo + "/tags?page_size=100"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Docker Hub returned %d", resp.StatusCode)
	}

	var result struct {
		Results []struct {
			Name string `json:"name"`
		} `json:"results"`
		Next *string `json:"next"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	tags := make([]string, 0, len(result.Results))
	for _, r := range result.Results {
		if r.Name != "" {
			tags = append(tags, r.Name)
		}
	}
	return tags, nil
}

// ParseImageForRegistry extracts the repo path for tag listing.
func ParseImageForRegistry(imageBase, registry string) string {
	if registry == "" || registry == "docker.io" || registry == "registry-1.docker.io" {
		if !strings.Contains(imageBase, "/") {
			return "library/" + imageBase
		}
		return imageBase
	}
	return imageBase
}
