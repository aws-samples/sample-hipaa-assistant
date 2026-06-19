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
