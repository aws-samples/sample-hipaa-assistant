package cfr

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// parseSection must turn real eCFR section XML into verbatim, cited text. The
// fixture is the live response for 45 CFR 164.312 (saved 2026-06-18).
func TestParseSection(t *testing.T) {
	data, err := os.ReadFile("testdata/164.312.xml")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	sec, err := ParseSection(data, "2026-06-17", "164.312")
	if err != nil {
		t.Fatalf("parseSection: %v", err)
	}

	if sec.Citation != "45 CFR 164.312" {
		t.Errorf("citation = %q, want 45 CFR 164.312", sec.Citation)
	}
	if !strings.Contains(sec.Heading, "Technical safeguards") {
		t.Errorf("heading = %q, want it to mention Technical safeguards", sec.Heading)
	}
	if sec.VersionDate != "2026-06-17" {
		t.Errorf("version date = %q, want 2026-06-17", sec.VersionDate)
	}
	if !strings.Contains(sec.SourceURL, "section-164.312") {
		t.Errorf("source url = %q, want a verifiable section link", sec.SourceURL)
	}
	if len(sec.Paragraphs) < 5 {
		t.Fatalf("got %d paragraphs, want the full section (>=5)", len(sec.Paragraphs))
	}

	// Trust check: verbatim regulation content and the Required/Addressable
	// designations must survive parsing exactly as published.
	body := strings.Join(sec.Paragraphs, "\n")
	for _, want := range []string{
		"Standard: Access control.",
		"Unique user identification (Required).",
		"Automatic logoff (Addressable).",
		"Encryption (Addressable).",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("parsed text missing verbatim phrase %q", want)
		}
	}
	// Inline formatting tags must not leak into the verbatim text.
	if strings.Contains(body, "<") || strings.Contains(body, ">") {
		t.Errorf("parsed text contains markup, expected plain verbatim text")
	}
}

func TestVerbatimText(t *testing.T) {
	cases := []struct{ in, want string }{
		{"<I>Standard: Access control.</I> Implement", "Standard: Access control. Implement"},
		{"a &amp; b", "a & b"},
		{"  multiple   spaces\n\there ", "multiple spaces here"},
		{"(Addressable)", "(Addressable)"},
		{"", ""},
	}
	for _, c := range cases {
		if got := verbatimText(c.in); got != c.want {
			t.Errorf("verbatimText(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
func TestIssueDateCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "title-45-latest.txt")

	if _, ok := readIssueDate(path); ok {
		t.Error("expected no cached date before write")
	}
	writeIssueDate(path, "2026-06-17")
	if date, ok := readIssueDate(path); !ok || date != "2026-06-17" {
		t.Errorf("readIssueDate = %q,%v; want 2026-06-17,true", date, ok)
	}
	if date, ok := readFreshIssueDate(path, time.Hour); !ok || date != "2026-06-17" {
		t.Errorf("readFreshIssueDate (fresh) = %q,%v; want 2026-06-17,true", date, ok)
	}
	// A zero TTL makes any cached file too old, so the network would be used.
	if _, ok := readFreshIssueDate(path, 0); ok {
		t.Error("expected stale result with zero TTL")
	}
}

func TestCitationSourceURL(t *testing.T) {
	cases := map[string]string{
		"164.312(b)":           "https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(b)",
		"164.312(a)(2)(iv)":    "https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(a)(2)(iv)",
		"164.308(a)(7)(ii)(A)": "https://www.ecfr.gov/current/title-45/section-164.308#p-164.308(a)(7)(ii)(A)",
		"164.312":              "https://www.ecfr.gov/current/title-45/section-164.312", // section-only: no anchor
	}
	for citation, want := range cases {
		if got := CitationSourceURL(citation); got != want {
			t.Errorf("CitationSourceURL(%q) = %q, want %q", citation, got, want)
		}
	}
}

func TestPartOf(t *testing.T) {
	cases := []struct{ section, want string }{
		{"164.312", "164"},
		{"164.308", "164"},
		{"160.103", "160"},
		{"164", "164"},
	}
	for _, c := range cases {
		if got := partOf(c.section); got != c.want {
			t.Errorf("partOf(%q) = %q, want %q", c.section, got, c.want)
		}
	}
}

func TestParseSectionErrors(t *testing.T) {
	if _, err := ParseSection([]byte("<DIV8></DIV8>"), "2026-06-17", "164.312"); err == nil {
		t.Error("expected error for a section with no paragraphs")
	}
	if _, err := ParseSection([]byte("not xml"), "2026-06-17", "164.312"); err == nil {
		t.Error("expected error for malformed XML")
	}
}

// TestSectionLive exercises the real eCFR API. It is skipped by default so the
// suite stays fast and offline; run with HIPAA_AGENT_LIVE=1 to verify the live
// contract still holds.
func TestSectionLive(t *testing.T) {
	if os.Getenv("HIPAA_AGENT_LIVE") != "1" {
		t.Skip("set HIPAA_AGENT_LIVE=1 to run the live eCFR test")
	}
	sec, err := NewClient().Section(context.Background(), "164.312")
	if err != nil {
		t.Fatalf("live Section: %v", err)
	}
	if !strings.Contains(sec.Heading, "Technical safeguards") {
		t.Errorf("live heading = %q", sec.Heading)
	}
	if sec.VersionDate == "" {
		t.Error("live section missing version date")
	}
}
