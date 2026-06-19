package code

import (
	"strings"
	"testing"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
)

// Every concern must map to a real control in the catalog, so review_code can
// attach the verbatim CFR for whatever the assistant flags.
func TestConcernsMapToCatalogControls(t *testing.T) {
	concerns := Concerns()
	if len(concerns) == 0 {
		t.Fatal("expected at least one code-review concern")
	}
	for _, c := range concerns {
		if c.Topic == "" || c.LookFor == "" {
			t.Errorf("%s: concern missing topic or look-for text", c.Citation)
		}
		if _, ok := catalog.ByCitation(c.Citation); !ok {
			t.Errorf("concern cites %s, which is not a catalog control", c.Citation)
		}
	}
}

// The checklist should cover the core application-code safeguards.
func TestConcernsCoverCoreControls(t *testing.T) {
	have := map[string]bool{}
	for _, c := range Concerns() {
		have[c.Citation] = true
	}
	for _, want := range []string{"164.312(e)(1)", "164.312(a)(2)(iv)", "164.312(a)(1)", "164.312(b)"} {
		if !have[want] {
			t.Errorf("expected a code-review concern for %s", want)
		}
	}
}

func TestConcernsLookForMentionsSpecifics(t *testing.T) {
	// A light guard that the guidance is concrete, not vague.
	joined := ""
	for _, c := range Concerns() {
		joined += " " + strings.ToLower(c.LookFor)
	}
	for _, term := range []string{"tls", "md5", "credential", "log"} {
		if !strings.Contains(joined, term) {
			t.Errorf("expected the checklist to mention %q", term)
		}
	}
}
