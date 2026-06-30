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

// TestStripTags covers the tag-stripping branches directly, including the
// documented edge cases the verbatim-text path relies on: a stray '<' with no
// closing '>' is left intact (never silently dropped), and multiple/adjacent
// tags are all removed.
func TestStripTags(t *testing.T) {
	cases := []struct{ in, want string }{
		{"<I>x</I>", "x"},
		{"a <b>c</b> d", "a c d"},
		{"<E T=\"03\">Encryption</E> (Addressable)", "Encryption (Addressable)"},
		{"a < b", "a < b"}, // stray '<' with no '>' is preserved
		{"open <tag no close", "open <tag no close"},
		{"plain text", "plain text"},
		{"", ""},
	}
	for _, c := range cases {
		if got := stripTags(c.in); got != c.want {
			t.Errorf("stripTags(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestSectionSourceURL covers the no-network URL builder used on offline paths
// (for example the CLI scan output) so it can cite a verifiable source.
func TestSectionSourceURL(t *testing.T) {
	cases := map[string]string{
		"164.312": "https://www.ecfr.gov/current/title-45/section-164.312",
		"164.308": "https://www.ecfr.gov/current/title-45/section-164.308",
	}
	for section, want := range cases {
		if got := SectionSourceURL(section); got != want {
			t.Errorf("SectionSourceURL(%q) = %q, want %q", section, got, want)
		}
	}
}

// TestReadIssueDateEmptyFile covers the branch where the cache file exists but
// holds only whitespace: it must report not-found rather than return a blank
// date that would later build a malformed URL.
func TestReadIssueDateEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "title-45-latest.txt")
	if err := os.WriteFile(path, []byte("   \n\t"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if date, ok := readIssueDate(path); ok {
		t.Errorf("readIssueDate of a whitespace-only file = %q,true; want not-found", date)
	}
}

// TestNewClient covers the constructor: it must return a usable client with a
// cache directory under the hipaa-assistant namespace and a bounded HTTP
// timeout (so a hung eCFR call cannot block the tool indefinitely).
func TestNewClient(t *testing.T) {
	c := NewClient()
	if c == nil {
		t.Fatal("NewClient returned nil")
	}
	if !strings.Contains(c.cacheDir, "hipaa-assistant") {
		t.Errorf("cacheDir = %q, want it under the hipaa-assistant namespace", c.cacheDir)
	}
	if c.httpClient == nil || c.httpClient.Timeout <= 0 {
		t.Errorf("httpClient must have a positive timeout, got %+v", c.httpClient)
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
