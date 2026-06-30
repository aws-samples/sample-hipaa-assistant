package report

import (
	"bytes"
	"encoding/json"
	"sort"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
)

// SARIF renders findings as a SARIF 2.1.0 document, the static-analysis
// interchange format consumed by CI systems, code-scanning dashboards, and AWS
// Security Hub. Each finding becomes a result whose ruleId is the HIPAA citation
// and whose helpUri deep-links to the verbatim eCFR paragraph; the run's rule
// descriptors are deduplicated by citation and carry the control's label. The
// level is "warning" because findings are advisory, never a compliance verdict.
func SARIF(items []Item) (string, error) {
	run := sarifRun{}
	run.Tool.Driver = sarifDriver{
		Name:            "hipaa-assistant",
		InformationURI:  "https://github.com/aws-samples/sample-hipaa-assistant",
		FullDescription: &sarifText{Text: disclaimer},
		Rules:           sarifRules(items),
	}
	run.Results = make([]sarifResult, 0, len(items))
	for _, it := range items {
		result := sarifResult{
			RuleID:  it.Citation,
			Level:   "warning",
			Message: sarifText{Text: sarifMessage(it)},
		}
		if it.File != "" {
			result.Locations = []sarifLocation{{
				PhysicalLocation: &sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: it.File},
				},
			}}
		}
		run.Results = append(run.Results, result)
	}

	doc := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// sarifMessage combines the issue and its recommendation into one result message.
func sarifMessage(it Item) string {
	msg := it.Issue
	if it.Source != "" {
		msg = it.Source + ": " + msg
	}
	if it.Remediation != "" {
		msg += "\nRecommendation: " + it.Remediation
	}
	return msg
}

// sarifRules builds the run's rule descriptors, one per distinct citation
// (first-seen order, then sorted by id for stable output), each carrying the
// control's label and a help URI to the eCFR paragraph.
func sarifRules(items []Item) []sarifRule {
	seen := map[string]bool{}
	var rules []sarifRule
	for _, it := range items {
		if it.Citation == "" || seen[it.Citation] {
			continue
		}
		seen[it.Citation] = true
		rule := sarifRule{ID: it.Citation, HelpURI: cfr.CitationSourceURL(it.Citation)}
		if c, ok := catalog.ByCitation(it.Citation); ok {
			rule.Name = c.Label
			rule.ShortDescription = &sarifText{Text: c.Label + " (" + string(c.Designation) + ")"}
		} else {
			rule.ShortDescription = &sarifText{Text: "HIPAA Security Rule " + it.Citation}
		}
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules
}

// SARIF 2.1.0 subset: only the fields this tool emits.
type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name            string      `json:"name"`
		InformationURI  string      `json:"informationUri,omitempty"`
		FullDescription *sarifText  `json:"fullDescription,omitempty"`
		Rules           []sarifRule `json:"rules"`
	}
	sarifRule struct {
		ID               string     `json:"id"`
		Name             string     `json:"name,omitempty"`
		ShortDescription *sarifText `json:"shortDescription,omitempty"`
		HelpURI          string     `json:"helpUri,omitempty"`
	}
	sarifResult struct {
		RuleID    string          `json:"ruleId"`
		Level     string          `json:"level"`
		Message   sarifText       `json:"message"`
		Locations []sarifLocation `json:"locations,omitempty"`
	}
	sarifLocation struct {
		PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	}
	sarifPhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	}
	sarifArtifactLocation struct {
		URI string `json:"uri"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
)
