package retrieval

import (
	"testing"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
)

func newRetriever() *LexicalRetriever { return NewLexical(catalog.Controls()) }

func topCitation(results []Result) string {
	if len(results) == 0 {
		return ""
	}
	return results[0].Control.Citation
}

func TestSearchRanksMostRelevantFirst(t *testing.T) {
	cases := []struct {
		query string
		want  string
	}{
		{"encrypt data at rest", "164.312(a)(2)(iv)"},
		{"audit logging", "164.312(b)"},
		{"multi-factor authentication for users", "164.312(d)"},
		{"automatic session timeout on inactivity", "164.312(a)(2)(iii)"},
	}
	r := newRetriever()
	for _, c := range cases {
		if got := topCitation(r.Search(c.query)); got != c.want {
			t.Errorf("Search(%q) top = %q, want %q", c.query, got, c.want)
		}
	}
}

func TestSearchByCitationReturnsSection(t *testing.T) {
	results := newRetriever().Search("164.312")
	want := 0
	for _, c := range catalog.Controls() {
		if c.Section == "164.312" {
			want++
		}
	}
	if len(results) != want {
		t.Errorf("citation query returned %d controls, want all %d in section 164.312", len(results), want)
	}
}

func TestSearchNoMatchIsEmpty(t *testing.T) {
	if got := newRetriever().Search("blockchain quantum teleportation"); len(got) != 0 {
		t.Errorf("expected no matches, got %d", len(got))
	}
}

func TestSearchScoresAreDescending(t *testing.T) {
	results := newRetriever().Search("encryption in transit tls")
	for i := 1; i < len(results); i++ {
		if results[i].Score > results[i-1].Score {
			t.Errorf("results not sorted by score at index %d", i)
		}
	}
}

func TestDistinctTermsDropsShortAndDuplicate(t *testing.T) {
	terms := distinctTerms("Encrypt the EPHI at rest, encrypt it in S3")
	seen := map[string]bool{}
	for _, term := range terms {
		if len(term) < 3 {
			t.Errorf("term %q shorter than 3 chars", term)
		}
		if seen[term] {
			t.Errorf("duplicate term %q", term)
		}
		seen[term] = true
	}
}
