// Package retrieval finds the controls relevant to a query. It is deliberately
// deterministic and citation-exact: the same query always returns the same
// controls, which is what a compliance tool needs for traceability and tests.
//
// Retriever is the seam that keeps a future semantic layer over the larger
// interpretation corpus an addition rather than a rewrite.
package retrieval

import (
	"sort"
	"strings"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
)

// Result is a matched control and its relevance score (count of distinct query
// terms found in the control's searchable text).
type Result struct {
	Control catalog.Control
	Score   int
}

// Retriever finds controls relevant to a natural-language query.
type Retriever interface {
	Search(query string) []Result
}

// LexicalRetriever scores controls by exact term overlap against their label,
// topics, AWS services, and citation.
type LexicalRetriever struct {
	controls  []catalog.Control
	haystacks []string
}

// NewLexical builds a retriever over the given controls.
func NewLexical(controls []catalog.Control) *LexicalRetriever {
	haystacks := make([]string, len(controls))
	for i, c := range controls {
		parts := append([]string{c.Label, c.Citation, c.Section}, c.Topics...)
		parts = append(parts, c.AWSServices...)
		haystacks[i] = strings.ToLower(strings.Join(parts, " "))
	}
	return &LexicalRetriever{controls: controls, haystacks: haystacks}
}

// Search returns matching controls ranked by score, highest first, preserving
// catalog order on ties. Controls with no matching term are omitted.
func (r *LexicalRetriever) Search(query string) []Result {
	terms := distinctTerms(query)
	results := make([]Result, 0, len(r.controls))
	for i, haystack := range r.haystacks {
		score := 0
		for _, term := range terms {
			if strings.Contains(haystack, term) {
				score++
			}
		}
		if score > 0 {
			results = append(results, Result{Control: r.controls[i], Score: score})
		}
	}
	sort.SliceStable(results, func(a, b int) bool { return results[a].Score > results[b].Score })
	return results
}

// distinctTerms lowercases the query and returns unique terms of at least three
// characters, splitting on anything that is not a letter, digit, or dot. That
// keeps useful short tokens (iam, tls, mfa, kms) while dropping noise words.
func distinctTerms(query string) []string {
	isTermChar := func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.'
	}
	seen := map[string]bool{}
	var terms []string
	for _, term := range strings.FieldsFunc(strings.ToLower(query), func(r rune) bool { return !isTermChar(r) }) {
		if len(term) >= 3 && !seen[term] {
			seen[term] = true
			terms = append(terms, term)
		}
	}
	return terms
}
