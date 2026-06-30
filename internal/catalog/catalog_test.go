package catalog

import (
	"os"
	"strings"
	"testing"

	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
)

func TestControlsWellFormed(t *testing.T) {
	valid := map[Designation]bool{Standard: true, Required: true, Addressable: true}
	seen := map[string]bool{}
	for _, c := range Controls() {
		if c.Citation == "" || c.Section == "" || c.Label == "" {
			t.Errorf("control %+v missing citation, section, or label", c)
		}
		if !valid[c.Designation] {
			t.Errorf("%s has invalid designation %q", c.Citation, c.Designation)
		}
		if seen[c.Citation] {
			t.Errorf("duplicate citation %s", c.Citation)
		}
		seen[c.Citation] = true
		if len(c.Topics) == 0 || len(c.AWSServices) == 0 || c.Guidance == "" {
			t.Errorf("%s missing topics, AWS services, or guidance", c.Citation)
		}
		if len(c.Sources) == 0 {
			t.Errorf("%s has no attributed source", c.Citation)
		}
		for _, s := range c.Sources {
			if s.Name == "" || !strings.HasPrefix(s.URL, "http") {
				t.Errorf("%s has a malformed source %+v", c.Citation, s)
			}
		}
	}
}

// TestByCitation covers the lookup used throughout the tool to attach a
// control's label and designation to a citation: a known citation resolves to
// its control, and an unknown one reports not-found rather than a zero control.
func TestByCitation(t *testing.T) {
	c, ok := ByCitation("164.312(b)")
	if !ok {
		t.Fatal("ByCitation(164.312(b)) = not found; want the audit-controls control")
	}
	if c.Label != "Audit controls" || c.Section != "164.312" {
		t.Errorf("ByCitation(164.312(b)) = %q/%q, want Audit controls/164.312", c.Label, c.Section)
	}
	if c.Designation != Standard {
		t.Errorf("164.312(b) designation = %q, want Standard", c.Designation)
	}
	if _, ok := ByCitation("164.312(z)(99)"); ok {
		t.Error("ByCitation of an unknown citation reported found; want not-found")
	}
	if _, ok := ByCitation(""); ok {
		t.Error("ByCitation(\"\") reported found; want not-found")
	}
}

// TestFormatSources covers the rendering used in tool output and reports: zero,
// one, and several sources, joined as "Name (URL); Name (URL)".
func TestFormatSources(t *testing.T) {
	if got := FormatSources(nil); got != "" {
		t.Errorf("FormatSources(nil) = %q, want empty string", got)
	}
	one := []Source{{Name: "NIST", URL: "https://example.test/nist"}}
	if got, want := FormatSources(one), "NIST (https://example.test/nist)"; got != want {
		t.Errorf("FormatSources(one) = %q, want %q", got, want)
	}
	two := []Source{
		{Name: "A", URL: "https://example.test/a"},
		{Name: "B", URL: "https://example.test/b"},
	}
	if got, want := FormatSources(two), "A (https://example.test/a); B (https://example.test/b)"; got != want {
		t.Errorf("FormatSources(two) = %q, want %q", got, want)
	}
}

// TestGenAIArchitectureSourceWired guards the wiring done for the AWS HIPAA
// GenAI architecture post: it must be attached to the controls whose mappings
// that article supplies, so the citation does not silently drop off in a future
// edit.
func TestGenAIArchitectureSourceWired(t *testing.T) {
	const wantURL = "https://aws.amazon.com/blogs/industries/building-a-hipaa-ready-generative-ai-architecture-for-healthcare-on-aws/"
	wantOn := []string{
		"164.312(a)(1)", "164.312(a)(2)(iv)", "164.312(b)", "164.312(c)(1)",
		"164.312(d)", "164.312(e)(1)", "164.312(e)(2)(ii)", "164.308(b)(1)",
	}
	for _, citation := range wantOn {
		c, ok := ByCitation(citation)
		if !ok {
			t.Errorf("%s not found in catalog", citation)
			continue
		}
		found := false
		for _, s := range c.Sources {
			if s.URL == wantURL {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s is missing the AWS HIPAA GenAI architecture source", citation)
		}
	}
}

// in the catalog must appear in the verbatim CFR text exactly as published.
// If we mislabel a Required spec as Addressable (or vice versa), this fails.
func TestDesignationsMatchRegulation(t *testing.T) {
	verbatimBySection := map[string]string{}
	load := func(section string) string {
		if text, ok := verbatimBySection[section]; ok {
			return text
		}
		data, err := os.ReadFile("../cfr/testdata/" + section + ".xml")
		if err != nil {
			t.Fatalf("read fixture for %s: %v", section, err)
		}
		parsed, err := cfr.ParseSection(data, "2026-06-17", section)
		if err != nil {
			t.Fatalf("parse fixture for %s: %v", section, err)
		}
		text := strings.Join(parsed.Paragraphs, "\n")
		verbatimBySection[section] = text
		return text
	}

	for _, c := range Controls() {
		verbatim := load(c.Section)
		var phrase string
		if c.Designation == Standard {
			// Sections format standards differently: 164.312 prefixes
			// "Standard:" inline, while 164.308(b) states the label without it.
			// Require the label text itself to appear verbatim.
			phrase = c.Label
		} else {
			// Required/Addressable always carry the inline designation marker.
			// This is the high-stakes distinction, so check it exactly.
			phrase = c.Label + " (" + string(c.Designation) + ")."
		}
		if !strings.Contains(verbatim, phrase) {
			t.Errorf("%s: regulation text for %s does not contain %q; label or designation is wrong",
				c.Citation, c.Section, phrase)
		}
	}
}
