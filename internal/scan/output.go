package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
)

// jsonFinding is one finding in the machine-readable JSON output.
type jsonFinding struct {
	File        string `json:"file"`
	Citation    string `json:"citation"`
	Resource    string `json:"resource,omitempty"`
	Type        string `json:"type,omitempty"`
	Issue       string `json:"issue"`
	Remediation string `json:"remediation"`
	Verify      string `json:"verify"`
}

// JSON renders scan results as a JSON array of findings, each carrying the
// citation's eCFR deep link, for machine consumption (CI, dashboards).
func JSON(results []Result) (string, error) {
	findings := []jsonFinding{}
	for _, r := range results {
		for _, f := range r.Findings {
			findings = append(findings, jsonFinding{
				File:        r.Path,
				Citation:    f.Citation,
				Resource:    f.Resource,
				Type:        f.Type,
				Issue:       f.Issue,
				Remediation: f.Remediation,
				Verify:      cfr.CitationSourceURL(f.Citation),
			})
		}
	}
	b, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ParseJSON reconstructs scan results from the JSON produced by JSON. It is the
// inverse of JSON, so the output of `review-infra` or `review-code` can be fed
// to the report renderer. It accepts one OR MORE concatenated JSON arrays, so
// piping both commands into report works:
//
//	{ hipaa-assistant review-infra infra/; hipaa-assistant review-code src/; } | hipaa-assistant report
//
// Findings are grouped by file in first-seen order; account-level findings
// round-trip back under the AccountScope path. The Verify link is recomputed
// from the citation, so a JSON->ParseJSON->JSON round-trip is stable.
func ParseJSON(data []byte) ([]Result, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var findings []jsonFinding
	for {
		var batch []jsonFinding
		err := dec.Decode(&batch)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		findings = append(findings, batch...)
	}

	var order []string
	byPath := map[string][]iac.Finding{}
	for _, f := range findings {
		if _, seen := byPath[f.File]; !seen {
			order = append(order, f.File)
		}
		byPath[f.File] = append(byPath[f.File], iac.Finding{
			Resource:    f.Resource,
			Type:        f.Type,
			Citation:    f.Citation,
			Issue:       f.Issue,
			Remediation: f.Remediation,
		})
	}
	results := make([]Result, 0, len(order))
	for _, path := range order {
		results = append(results, Result{Path: path, Findings: byPath[path]})
	}
	return results, nil
}

// SARIF 2.1.0 types (minimal subset: tool driver + rules + results).
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string    `json:"id"`
	ShortDescription sarifText `json:"shortDescription"`
	HelpURI          string    `json:"helpUri"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

// SARIF renders scan results as SARIF 2.1.0 for GitHub code scanning and other
// static-analysis tooling. Findings are advisory, so every result uses level
// "warning"; each distinct citation becomes a rule whose helpUri deep-links to
// the eCFR paragraph.
func SARIF(results []Result, version string) (string, error) {
	seenRule := map[string]bool{}
	rules := []sarifRule{}
	sarifResults := []sarifResult{}

	for _, r := range results {
		for _, f := range r.Findings {
			if !seenRule[f.Citation] {
				seenRule[f.Citation] = true
				rules = append(rules, sarifRule{
					ID:               f.Citation,
					ShortDescription: sarifText{Text: "HIPAA Security Rule " + f.Citation},
					HelpURI:          cfr.CitationSourceURL(f.Citation),
				})
			}
			sarifResults = append(sarifResults, sarifResult{
				RuleID:    f.Citation,
				Level:     "warning",
				Message:   sarifText{Text: f.Issue + " Remediation: " + f.Remediation},
				Locations: []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifact{URI: r.Path}}}},
			})
		}
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "hipaa-assistant",
				InformationURI: "https://github.com/aws-samples/sample-hipaa-assistant",
				Version:        version,
				Rules:          rules,
			}},
			Results: sarifResults,
		}},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
