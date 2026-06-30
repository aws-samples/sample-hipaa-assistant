package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestSARIFStructure verifies the SARIF 2.1.0 document: valid JSON, the version
// and tool driver, one deduplicated rule descriptor per citation with an eCFR
// help URI, a warning-level result per finding carrying the issue and
// recommendation, and a physical location only when a finding has a file.
func TestSARIFStructure(t *testing.T) {
	items := []Item{
		{Source: "infra/main.tf: aws_db_instance.db", Citation: "164.312(a)(2)(iv)", Issue: "Not encrypted at rest.", Remediation: "Set storage_encrypted = true.", File: "infra/main.tf"},
		{Source: "infra/main.tf: aws_ebs_volume.v", Citation: "164.312(a)(2)(iv)", Issue: "Volume not encrypted.", Remediation: "Set encrypted = true.", File: "infra/main.tf"},
		{Source: "Account-level", Citation: "164.312(b)", Issue: "No trail.", Remediation: "Add CloudTrail."}, // no File
	}
	out, err := SARIF(items)
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}

	var doc sarifLog
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v", err)
	}
	if doc.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", doc.Version)
	}
	if !strings.Contains(doc.Schema, "sarif-schema-2.1.0") {
		t.Errorf("schema = %q, want the 2.1.0 schema URL", doc.Schema)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "hipaa-assistant" {
		t.Errorf("driver name = %q, want hipaa-assistant", run.Tool.Driver.Name)
	}

	// Rules: deduplicated by citation (two a2iv findings -> one rule), with eCFR help URIs.
	if len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("got %d rule descriptors, want 2 (deduped by citation)", len(run.Tool.Driver.Rules))
	}
	for _, r := range run.Tool.Driver.Rules {
		if !strings.HasPrefix(r.HelpURI, "https://www.ecfr.gov/current/title-45/section-164.312") {
			t.Errorf("rule %s helpUri = %q, want an eCFR deep link", r.ID, r.HelpURI)
		}
	}

	// Results: one per finding, warning level, message carries issue + recommendation.
	if len(run.Results) != 3 {
		t.Fatalf("got %d results, want 3", len(run.Results))
	}
	for _, res := range run.Results {
		if res.Level != "warning" {
			t.Errorf("result %s level = %q, want warning", res.RuleID, res.Level)
		}
	}
	if !strings.Contains(run.Results[0].Message.Text, "Not encrypted at rest.") ||
		!strings.Contains(run.Results[0].Message.Text, "Recommendation: Set storage_encrypted = true.") {
		t.Errorf("first result message missing issue/recommendation: %q", run.Results[0].Message.Text)
	}
	// File-located findings carry a physical location; the account-level one does not.
	if len(run.Results[0].Locations) != 1 || run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "infra/main.tf" {
		t.Errorf("first result should be located at infra/main.tf, got %+v", run.Results[0].Locations)
	}
	if len(run.Results[2].Locations) != 0 {
		t.Errorf("account-level result should have no physical location, got %+v", run.Results[2].Locations)
	}
}

func TestSARIFEmptyIsValid(t *testing.T) {
	out, err := SARIF(nil)
	if err != nil {
		t.Fatalf("SARIF(nil): %v", err)
	}
	var doc sarifLog
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("empty SARIF is not valid JSON: %v", err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 0 {
		t.Errorf("empty SARIF should have one run with zero results, got %+v", doc.Runs)
	}
}
