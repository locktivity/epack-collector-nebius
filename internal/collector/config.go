package collector

import "errors"

// Config is the collector's configuration from epack.yaml. The SDK reads
// the level key itself, through componentsdk.CollectorContext.Level.
type Config struct {
	// TenantID is the Nebius AI Cloud tenant to collect from.
	TenantID string
	// ProjectIDs are the tenant's projects the collector reads resources in.
	ProjectIDs []string
}

// ParseConfig reads Config from the collector's config. The SDK has already
// checked the config against docs/schema/config.json, so a config that
// reaches it matches. A missing or malformed field is still an error, which
// Run reports as a config error (exit 2).
func ParseConfig(raw map[string]any) (Config, error) {
	tenant, ok := raw["tenant_id"].(string)
	if !ok || tenant == "" {
		return Config{}, errors.New("tenant_id must be a non-empty string")
	}
	list, ok := raw["project_ids"].([]any)
	if !ok || len(list) == 0 {
		return Config{}, errors.New("project_ids must list at least one project")
	}
	projects := make([]string, 0, len(list))
	for _, v := range list {
		id, ok := v.(string)
		if !ok || id == "" {
			return Config{}, errors.New("project_ids must hold non-empty strings")
		}
		projects = append(projects, id)
	}
	return Config{TenantID: tenant, ProjectIDs: projects}, nil
}
