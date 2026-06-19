package report

import (
	"context"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
)

type fakeRegs struct{}

func (fakeRegs) Section(context.Context, string) (*cfr.Section, error) {
	return &cfr.Section{
		Citation:    "45 CFR 164.312",
		Heading:     "§ 164.312 Technical safeguards.",
		Paragraphs:  []string{"(a)(1) Standard: Access control. Implement technical policies..."},
		VersionDate: "2026-06-17",
		SourceURL:   "https://www.ecfr.gov/current/title-45/section-164.312",
	}, nil
}

func sampleItems() []Item {
	return []Item{
		{Source: "infra/main.tf: aws_db_instance.db", Citation: "164.312(a)(2)(iv)", Issue: "Not encrypted at rest.", Remediation: "Set storage_encrypted = true."},
		{Source: "infra/template.json: (template)", Citation: "164.312(b)", Issue: "No trail.", Remediation: "Add CloudTrail."},
	}
}

func TestMarkdownIsSelfGrounding(t *testing.T) {
	out, err := Markdown(context.Background(), sampleItems(), fakeRegs{})
	if err != nil {
		t.Fatalf("Markdown: %v", err)
	}
	for _, want := range []string{
		"not legal advice",
		"Business Associate Addendum",
		"### 164.312(a)(2)(iv) Encryption and decryption (Addressable)",
		"infra/main.tf: aws_db_instance.db",
		"Remediation: Set storage_encrypted = true.",
		"## Verbatim regulation text",
		"2026-06-17",
		"https://www.ecfr.gov/current/title-45/section-164.312",
		"> (a)(1) Standard: Access control.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q", want)
		}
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
	if records[0][0] != "Source" || records[0][2] != "Control" {
		t.Errorf("unexpected header: %v", records[0])
	}
	if records[1][2] != "Encryption and decryption" {
		t.Errorf("expected control label resolved from catalog, got %q", records[1][2])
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
	if got := records[1][0]; !strings.HasPrefix(got, "'=") {
		t.Errorf("formula-leading Source field not neutralized: %q", got)
	}
}

func TestHTMLIsSelfContainedWithCSVDownload(t *testing.T) {
	out, err := HTML(context.Background(), sampleItems(), fakeRegs{})
	if err != nil {
		t.Fatalf("HTML: %v", err)
	}
	for _, want := range []string{
		"<!DOCTYPE html>",
		"not legal advice",
		`id="downloadCsv"`,
		"const csvData=",
		"164.312(a)(2)(iv)",
		"<blockquote>",
		`href="https://www.ecfr.gov/current/title-45/section-164.312"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("html missing %q", want)
		}
	}
}

func TestEmptyReportIsSafe(t *testing.T) {
	md, _ := Markdown(context.Background(), nil, fakeRegs{})
	if !strings.Contains(md, "No potential issues were reported") {
		t.Error("expected a safe empty-report message in markdown")
	}
	htmlOut, _ := HTML(context.Background(), nil, fakeRegs{})
	if !strings.Contains(htmlOut, "No potential issues were reported") {
		t.Error("expected a safe empty-report message in html")
	}
}

// Untrusted finding fields (for example a crafted resource name) must be
// escaped by html/template, never rendered as live markup, in both the HTML
// body and the embedded CSV download literal.
func TestHTMLEscapesUntrustedFields(t *testing.T) {
	items := []Item{{
		Source:      `<script>alert('xss')</script>`,
		Citation:    "164.312(b)",
		Issue:       `<img src=x onerror=alert(1)>`,
		Remediation: "fix",
	}}
	out, err := HTML(context.Background(), items, fakeRegs{})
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
