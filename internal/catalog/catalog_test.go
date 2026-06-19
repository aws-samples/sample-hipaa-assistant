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
	data, err := os.ReadFile("../cfr/testdata/164.312.xml")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	section, err := cfr.ParseSection(data, "2026-06-17", "164.312")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	verbatim := strings.Join(section.Paragraphs, "\n")

	for _, c := range Controls() {
		if c.Section != "164.312" {
			continue
		}
		var phrase string
		if c.Designation == Standard {
			phrase = "Standard: " + c.Label + "."
		} else {
			phrase = c.Label + " (" + string(c.Designation) + ")."
		}
		if !strings.Contains(verbatim, phrase) {
			t.Errorf("%s: regulation text does not contain %q; label or designation is wrong",
				c.Citation, phrase)
		}
	}
}
