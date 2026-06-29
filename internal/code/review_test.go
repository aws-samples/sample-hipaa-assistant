package code

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

type fakeAnalyzer struct{ resp string }

func (f fakeAnalyzer) Analyze(context.Context, string, []byte) (string, error) {
	return f.resp, nil
}

const reviewSrc = "client.verify = False\nhashlib.md5(patient_ssn)\n"

// parseAndVerify keeps only findings whose quote is verbatim in the file and
// whose citation is a recognized concern; it drops fabricated evidence and
// fabricated/out-of-scope citations.
func TestParseAndVerifyDropsUngrounded(t *testing.T) {
	raw := `[
	  {"citation":"164.312(e)(1)","line":1,"quote":"verify = False","issue":"TLS verification disabled","remediation":"Enable verification"},
	  {"citation":"164.312(a)(2)(iv)","line":2,"quote":"sha512(data)","issue":"weak crypto","remediation":"x"},
	  {"citation":"164.999(z)","line":1,"quote":"verify = False","issue":"bogus control","remediation":"x"},
	  {"citation":"164.312(b)","line":1,"quote":"","issue":"empty quote","remediation":"x"}
	]`
	got, err := parseAndVerify("client.py", []byte(reviewSrc), raw)
	if err != nil {
		t.Fatalf("parseAndVerify: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 verified finding, got %d: %+v", len(got), got)
	}
	if got[0].Citation != "164.312(e)(1)" || got[0].Quote != "verify = False" || got[0].File != "client.py" {
		t.Errorf("unexpected finding: %+v", got[0])
	}
}

// The JSON array is extracted even when the model wraps it in prose or fences.
func TestParseAndVerifyToleratesFences(t *testing.T) {
	raw := "Here are the findings:\n```json\n[{\"citation\":\"164.312(e)(1)\",\"line\":1,\"quote\":\"verify = False\",\"issue\":\"x\",\"remediation\":\"y\"}]\n```"
	got, err := parseAndVerify("client.py", []byte(reviewSrc), raw)
	if err != nil {
		t.Fatalf("parseAndVerify: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 finding from fenced JSON, got %d", len(got))
	}
}

// Models often decorate the citation (brackets echoed from the prompt, a
// section sign, or a "45 CFR" prefix); the gate normalizes all of these to the
// bare code so a correctly-grounded finding is not dropped on formatting alone.
func TestParseAndVerifyToleratesBracketedCitation(t *testing.T) {
	for _, citation := range []string{"[164.312(e)(1)]", "§164.312(e)(1)", "45 CFR 164.312(e)(1)", " 164.312(e)(1) "} {
		raw := `[{"citation":"` + citation + `","line":1,"quote":"verify = False","issue":"TLS off","remediation":"enable"}]`
		got, err := parseAndVerify("client.py", []byte(reviewSrc), raw)
		if err != nil {
			t.Fatalf("parseAndVerify(%q): %v", citation, err)
		}
		if len(got) != 1 {
			t.Fatalf("citation %q: expected 1 finding, got %d", citation, len(got))
		}
		if got[0].Citation != "164.312(e)(1)" {
			t.Errorf("citation %q: stored %q, want canonical 164.312(e)(1)", citation, got[0].Citation)
		}
	}
}

// Parentheses are part of the citation and must never be stripped by
// normalization.
func TestNormalizeCitationKeepsParentheses(t *testing.T) {
	if got := normalizeCitation("[164.312(a)(2)(iv)]"); got != "164.312(a)(2)(iv)" {
		t.Errorf("normalizeCitation stripped parens: got %q", got)
	}
}

// Review walks for source files and returns verified findings per file.
func TestReviewVerifiesAcrossFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "client.py"), []byte(reviewSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not source"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := fakeAnalyzer{resp: `[{"citation":"164.312(e)(1)","line":1,"quote":"verify = False","issue":"TLS off","remediation":"enable"}]`}
	got, reviewed, skipped, err := Review(context.Background(), []string{dir}, fake, nil)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if reviewed != 1 {
		t.Fatalf("expected 1 source file reviewed (only client.py), got %d", reviewed)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped files, got %v", skipped)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 finding (only client.py is a source file), got %d", len(got))
	}
	if filepath.Base(got[0].File) != "client.py" {
		t.Errorf("expected finding on client.py, got %q", got[0].File)
	}
}

// extractFindings recovers the findings array even when the model wraps it in
// fences, prefaces it with prose (including a bracketed citation), or wraps it
// in an object; an empty array yields no findings.
func TestExtractFindingsTolerant(t *testing.T) {
	good := `{"citation":"164.312(e)(1)","line":1,"quote":"verify = False","issue":"x","remediation":"y"}`
	cases := []struct {
		name string
		raw  string
		want int
	}{
		{"bare array", "[" + good + "]", 1},
		{"fenced", "```json\n[" + good + "]\n```", 1},
		{"prose prefix with bracketed citation", "Found [164.312(e)(1)] here:\n[" + good + "]", 1},
		{"object wrapped", `{"findings":[` + good + `]}`, 1},
		{"empty array", "[]", 0},
	}
	for _, c := range cases {
		fs, err := extractFindings(c.raw)
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
			continue
		}
		if len(fs) != c.want {
			t.Errorf("%s: got %d findings, want %d", c.name, len(fs), c.want)
		}
	}
}

// A response with no parseable findings array errors (so the caller skips that
// file) rather than being mistaken for a clean result. Malformed JSON is never
// "repaired" into findings.
func TestExtractFindingsRejectsNonJSON(t *testing.T) {
	if _, err := extractFindings("No issues found in this file."); err == nil {
		t.Error("expected error for prose with no JSON array")
	}
	if _, err := extractFindings(`["citation": "164.312(e)(1)"]`); err == nil {
		t.Error("expected error for malformed array (missing object braces)")
	}
}

type pathAnalyzer struct{ byBase map[string]string }

func (p pathAnalyzer) Analyze(_ context.Context, path string, _ []byte) (string, error) {
	return p.byBase[filepath.Base(path)], nil
}

// One file's unparseable model response is skipped (reported in skipped) and the
// review continues; the good file's finding is still returned, and there is no
// hard error.
func TestReviewSkipsUnparseableAndContinues(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"good.py", "bad.py"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(reviewSrc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fake := pathAnalyzer{byBase: map[string]string{
		"good.py": `[{"citation":"164.312(e)(1)","line":1,"quote":"verify = False","issue":"TLS off","remediation":"enable"}]`,
		"bad.py":  `["citation": "164.312(e)(1)", oops not json`,
	}}
	got, reviewed, skipped, err := Review(context.Background(), []string{dir}, fake, nil)
	if err != nil {
		t.Fatalf("Review returned a hard error for one bad file: %v", err)
	}
	if reviewed != 2 {
		t.Fatalf("expected 2 source files reviewed, got %d", reviewed)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 finding from good.py, got %d", len(got))
	}
	if len(skipped) != 1 || filepath.Base(skipped[0]) != "bad.py" {
		t.Fatalf("expected bad.py skipped, got %v", skipped)
	}
}
