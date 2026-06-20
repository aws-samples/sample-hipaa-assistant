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
	got, err := Review(context.Background(), []string{dir}, fake, nil)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 finding (only client.py is a source file), got %d", len(got))
	}
	if filepath.Base(got[0].File) != "client.py" {
		t.Errorf("expected finding on client.py, got %q", got[0].File)
	}
}
