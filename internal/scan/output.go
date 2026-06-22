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

// ParseJSON is the inverse of JSON: it reconstructs results from the JSON emitted
// by review-infra or review-code so they can be piped to the report renderer. It
// accepts one or more concatenated JSON arrays (so both commands can be piped
// into one report). Findings are grouped by file in first-seen order, account-
// level findings round-trip under AccountScope, and the Verify link is recomputed
// from the citation so a round-trip is stable.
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

	b := NewResultBuilder()
	for _, f := range findings {
		b.Add(f.File, iac.Finding{
			Resource:    f.Resource,
			Type:        f.Type,
			Citation:    f.Citation,
			Issue:       f.Issue,
			Remediation: f.Remediation,
		})
	}
	return b.Results(), nil
}
