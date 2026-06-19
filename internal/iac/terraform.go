package iac

import (
	"fmt"
	"sort"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// ParseTerraform normalizes Terraform HCL into resources. Each `resource
// "type" "name" { ... }` block becomes a Resource whose Properties hold the
// literal attribute values and nested blocks. Attributes that reference
// variables or other resources cannot be resolved statically and are omitted,
// so the scanner only acts on what is literally declared. Resources are
// returned name-sorted for stable output.
func ParseTerraform(data []byte) ([]Resource, error) {
	file, diagnostics := hclsyntax.ParseConfig(data, "main.tf", hcl.InitialPos)
	if diagnostics.HasErrors() {
		return nil, fmt.Errorf("parse Terraform: %s", diagnostics.Error())
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, fmt.Errorf("parse Terraform: unexpected body type")
	}

	var resources []Resource
	for _, block := range body.Blocks {
		if block.Type != "resource" || len(block.Labels) != 2 {
			continue
		}
		resources = append(resources, Resource{
			Type:       block.Labels[0],
			Name:       block.Labels[1],
			Properties: bodyToMap(block.Body),
		})
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].Name < resources[j].Name })
	return resources, nil
}

// bodyToMap collects an HCL block body's literal attributes and nested blocks.
// Nested blocks of the same type accumulate into a slice (e.g. multiple
// `ingress` blocks), mirroring how the rules expect to read them.
func bodyToMap(body *hclsyntax.Body) map[string]any {
	properties := map[string]any{}
	for name, attr := range body.Attributes {
		if value, diags := attr.Expr.Value(nil); !diags.HasErrors() {
			properties[name] = ctyToGo(value)
		}
	}
	for _, block := range body.Blocks {
		existing, _ := properties[block.Type].([]any)
		properties[block.Type] = append(existing, bodyToMap(block.Body))
	}
	return properties
}

// ctyToGo converts a literal cty value into a plain Go value the rules can read.
func ctyToGo(value cty.Value) any {
	if value.IsNull() || !value.IsKnown() {
		return nil
	}
	switch t := value.Type(); {
	case t == cty.Bool:
		return value.True()
	case t == cty.String:
		return value.AsString()
	case t == cty.Number:
		f, _ := value.AsBigFloat().Float64()
		return f
	case t.IsListType() || t.IsTupleType() || t.IsSetType():
		var items []any
		for it := value.ElementIterator(); it.Next(); {
			_, element := it.Element()
			items = append(items, ctyToGo(element))
		}
		return items
	case t.IsObjectType() || t.IsMapType():
		items := map[string]any{}
		for it := value.ElementIterator(); it.Next(); {
			key, element := it.Element()
			items[key.AsString()] = ctyToGo(element)
		}
		return items
	}
	return nil
}
