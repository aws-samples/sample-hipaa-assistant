package report

import (
	"encoding/csv"
	"strings"
	"testing"
)

func sampleItems() []Item {
	return []Item{
		{Source: "infra/main.tf: aws_db_instance.db", Citation: "164.312(a)(2)(iv)", Issue: "Not encrypted at rest.", Remediation: "Set storage_encrypted = true."},
		{Source: "Account-level", Citation: "164.312(b)", Issue: "No trail.", Remediation: "Add CloudTrail."},
	}
}

func TestMarkdownStructure(t *testing.T) {
	out, err := Markdown(sampleItems())
	if err != nil {
		t.Fatalf("Markdown: %v", err)
	}
	for _, want := range []string{
		"not legal advice",
		"Business Associate Addendum",
		"## Findings (2)",
		"| Citation | Control | Resource | Issue | Recommendation |",
		"[164.312(a)(2)(iv)](<https://www.ecfr.gov/current/title-45/section-164.312#p-164.312",
		"Encryption and decryption (Addressable)",
		"infra/main.tf: aws_db_instance.db",
		"Set storage_encrypted = true.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	if strings.Contains(out, "Verbatim regulation text") {
		t.Error("report should no longer dump verbatim regulation text")
	}
	if strings.Contains(out, "### ") {
		t.Error("report should be a table, not grouped under control headings")
	}
}

func TestCSVHasHeaderAndRowPerItem(t *testing.T) {
	out, err := CSV(sampleItems())
	if err != nil {
		t.Fatalf("CSV: %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("got %d rows, want header + 2 items", len(records))
	}
	if records[0][0] != "Citation" || records[0][1] != "Control" || records[0][2] != "Resource" {
		t.Errorf("unexpected header: %v", records[0])
	}
	if records[1][1] != "Encryption and decryption (Addressable)" {
		t.Errorf("expected combined control label + designation, got %q", records[1][1])
	}
}

func TestCSVGuardsAgainstFormulaInjection(t *testing.T) {
	items := []Item{
		{Source: "=cmd|'/c calc'!A1", Citation: "164.312(b)", Issue: "x", Remediation: "y"},
	}
	out, err := CSV(items)
	if err != nil {
		t.Fatalf("CSV: %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if got := records[1][2]; !strings.HasPrefix(got, "'=") {
		t.Errorf("formula-leading Resource field not neutralized: %q", got)
	}
}

func TestHTMLIsSelfContainedWithCSVDownload(t *testing.T) {
	out, err := HTML(sampleItems())
	if err != nil {
		t.Fatalf("HTML: %v", err)
	}
	for _, want := range []string{
		"<!DOCTYPE html>",
		"not legal advice",
		`id="downloadCsv"`,
		"const csvData=",
		"<table>",
		"<th>Citation</th>",
		"<th>Recommendation</th>",
		"164.312(a)(2)(iv)",
		`href="https://www.ecfr.gov/current/title-45/section-164.312#p-164.312`, // eCFR paragraph deep link on the citation
	} {
		if !strings.Contains(out, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(out, "<blockquote>") {
		t.Error("report should no longer render verbatim regulation blockquotes")
	}
}

func TestEmptyReportIsSafe(t *testing.T) {
	md, _ := Markdown(nil)
	if !strings.Contains(md, "No potential issues were reported") {
		t.Error("expected a safe empty-report message in markdown")
	}
	htmlOut, _ := HTML(nil)
	if !strings.Contains(htmlOut, "No potential issues were reported") {
		t.Error("expected a safe empty-report message in html")
	}
}

// Untrusted finding fields (for example a crafted resource name) must be
// escaped by html/template, never rendered as live markup.
func TestHTMLEscapesUntrustedFields(t *testing.T) {
	items := []Item{{
		Source:      `<script>alert('xss')</script>`,
		Citation:    "164.312(b)",
		Issue:       `<img src=x onerror=alert(1)>`,
		Remediation: "fix",
	}}
	out, err := HTML(items)
	if err != nil {
		t.Fatalf("HTML: %v", err)
	}
	if strings.Contains(out, "<script>alert(") {
		t.Error("raw <script> from a finding field leaked into HTML output")
	}
	if strings.Contains(out, "<img src=x onerror") {
		t.Error("raw <img onerror> from a finding field leaked into HTML output")
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Error("expected the injected payload to be HTML-escaped")
	}
}
