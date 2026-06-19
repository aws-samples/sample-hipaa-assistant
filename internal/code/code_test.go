package code

import (
	"strings"
	"testing"
)

func citations(findings []Finding) map[string]bool {
	got := map[string]bool{}
	for _, f := range findings {
		got[f.Citation] = true
	}
	return got
}

func TestReviewFlagsHighSignalPatterns(t *testing.T) {
	cases := []struct {
		name     string
		source   string
		citation string
	}{
		{"python tls off", `requests.get(url, verify=False)`, "164.312(e)(1)"},
		{"go tls off", `tls.Config{InsecureSkipVerify: true}`, "164.312(e)(1)"},
		{"weak crypto", `h := md5.New()`, "164.312(a)(2)(iv)"},
		{"aws key", `const key = "AKIAIOSFODNN7EXAMPLE"`, "164.312(a)(1)"},
		{"phi in logs", `logger.info("patient ssn=" + ssn)`, "164.312(a)(1)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !citations(Review([]byte(c.source)))[c.citation] {
				t.Errorf("expected %s for %q", c.citation, c.source)
			}
		})
	}
}

func TestReviewReportsLineAndSnippet(t *testing.T) {
	source := "package main\n\nfunc main() {\n  client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}\n}\n"
	findings := Review([]byte(source))
	if len(findings) == 0 {
		t.Fatal("expected a finding")
	}
	if findings[0].Line != 4 {
		t.Errorf("line = %d, want 4", findings[0].Line)
	}
	if !strings.Contains(findings[0].Snippet, "InsecureSkipVerify") {
		t.Errorf("snippet missing evidence: %q", findings[0].Snippet)
	}
}

func TestReviewIgnoresPlaceholdersAndCleanCode(t *testing.T) {
	clean := []string{
		`password = "<your-password-here>"`,
		`api_key = "changeme"`,
		`def add(a, b): return a + b`,
		`const verify = true`,
	}
	for _, line := range clean {
		if f := Review([]byte(line)); len(f) != 0 {
			t.Errorf("expected no finding for %q, got %+v", line, f)
		}
	}
}

func TestReviewHardeningReducesFalsePositives(t *testing.T) {
	// A credential mentioned in a comment must not be flagged.
	if f := Review([]byte(`// example: password = "supersecretvalue123"`)); len(f) != 0 {
		t.Errorf("comment line should not be flagged, got %+v", f)
	}
	// "description" contains "des" but is not a weak-crypto usage.
	if f := Review([]byte(`String description = getDescription();`)); len(f) != 0 {
		t.Errorf("non-crypto 'des' substring should not be flagged, got %+v", f)
	}
	// A real weak-crypto call is still flagged (regression guard).
	if !citations(Review([]byte(`h := md5.New()`)))["164.312(a)(2)(iv)"] {
		t.Error("expected md5.New() to still be flagged as weak crypto")
	}
	// A weak algorithm named in a cipher string is still flagged.
	if !citations(Review([]byte(`Cipher.getInstance("DES/ECB/PKCS5Padding")`)))["164.312(a)(2)(iv)"] {
		t.Error("expected a DES/ECB cipher string to be flagged")
	}
}
