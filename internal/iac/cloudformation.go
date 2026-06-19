package iac

import (
	"fmt"
	"sort"

	"gopkg.in/yaml.v3"
)

// ParseCloudFormation normalizes a CloudFormation template (JSON or YAML) into
// resources. JSON is valid YAML, so one parser handles both. CloudFormation
// short-form intrinsics (!Ref, !Sub, !GetAtt) carry custom YAML tags; we keep
// the underlying value and ignore the tag, since structural checks do not need
// to resolve intrinsics. Resources are returned name-sorted for stable output.
func ParseCloudFormation(data []byte) ([]Resource, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse CloudFormation: %w", err)
	}
	template, ok := nodeToValue(&root).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("parse CloudFormation: template is not a mapping")
	}
	declared, ok := template["Resources"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("parse CloudFormation: no Resources section")
	}

	names := make([]string, 0, len(declared))
	for name := range declared {
		names = append(names, name)
	}
	sort.Strings(names)

	resources := make([]Resource, 0, len(names))
	for _, name := range names {
		entry, _ := declared[name].(map[string]any)
		resourceType, _ := entry["Type"].(string)
		properties, _ := entry["Properties"].(map[string]any)
		resources = append(resources, Resource{Name: name, Type: resourceType, Properties: properties})
	}
	return resources, nil
}

// nodeToValue converts a YAML node tree into plain Go values, dropping custom
// intrinsic tags and representing scalars as strings (isTrue handles booleans).
func nodeToValue(node *yaml.Node) any {
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			return nil
		}
		return nodeToValue(node.Content[0])
	case yaml.MappingNode:
		mapping := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			mapping[node.Content[i].Value] = nodeToValue(node.Content[i+1])
		}
		return mapping
	case yaml.SequenceNode:
		sequence := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			sequence = append(sequence, nodeToValue(child))
		}
		return sequence
	case yaml.ScalarNode:
		return node.Value
	case yaml.AliasNode:
		if node.Alias != nil {
			return nodeToValue(node.Alias)
		}
	}
	return nil
}
