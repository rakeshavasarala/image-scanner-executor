package registry

import (
	"os"
)

// ResolveRegistryConfigs builds registry configs from the config file and environment.
func ResolveRegistryConfigs(registries []RegistryConfig, getEnv func(string) string) []RegistryConfig {
	if getEnv == nil {
		getEnv = os.Getenv
	}
	out := make([]RegistryConfig, len(registries))
	for i, r := range registries {
		out[i] = r
		if r.Config != nil {
			if envVar := r.Config["env_var"]; envVar != "" {
				if token := getEnv(envVar); token != "" {
					out[i].Token = token
				}
			}
		}
	}
	return out
}

// RegistryConfigFromAppConfig converts app config registries to registry client configs.
func RegistryConfigFromAppConfig(url, envVar string, getEnv func(string) string) RegistryConfig {
	token := ""
	if envVar != "" && getEnv != nil {
		token = getEnv(envVar)
	}
	return RegistryConfig{
		URL:   url,
		Token: token,
		Config: map[string]string{
			"env_var": envVar,
		},
	}
}
