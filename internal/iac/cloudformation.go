package iac

import (
	"encoding/json"
	"fmt"
	"sort"
)

// ParseCloudFormationJSON normalizes a CloudFormation template in JSON form into
// resources. Resources are returned in a deterministic (name-sorted) order so
// scan output is stable and testable.
func ParseCloudFormationJSON(data []byte) ([]Resource, error) {
	var template struct {
		Resources map[string]struct {
			Type       string         `json:"Type"`
			Properties map[string]any `json:"Properties"`
		} `json:"Resources"`
	}
	if err := json.Unmarshal(data, &template); err != nil {
		return nil, fmt.Errorf("parse CloudFormation JSON: %w", err)
	}

	names := make([]string, 0, len(template.Resources))
	for name := range template.Resources {
		names = append(names, name)
	}
	sort.Strings(names)

	resources := make([]Resource, 0, len(names))
	for _, name := range names {
		entry := template.Resources[name]
		resources = append(resources, Resource{
			Name:       name,
			Type:       entry.Type,
			Properties: entry.Properties,
		})
	}
	return resources, nil
}
