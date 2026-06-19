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

// TestDesignationsMatchRegulation is the credibility guard: every designation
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
