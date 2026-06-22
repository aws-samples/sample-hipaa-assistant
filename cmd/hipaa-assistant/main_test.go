package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws-samples/sample-hipaa-assistant/internal/code"
	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
	"github.com/aws-samples/sample-hipaa-assistant/internal/scan"
)

const (
	gappyTemplate = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{}}}}`
	cleanTemplate = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{}}},"T":{"Type":"AWS::CloudTrail::Trail","Properties":{}}}}`
	brokenJSON    = `{"Resorces":{"B":{"Type":"AWS::S3::Bucket"}}}`
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what
// it wrote.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	original := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = original
	data, _ := io.ReadAll(r)
	return string(data)
}

// printScanText renders the canonical scan.Paths shape: resource findings per
// file, and the AccountScope result under one "Account-level" heading.
func TestPrintScanTextRendersAccountAndResourceFindings(t *testing.T) {
	results := []scan.Result{
		{Path: "a.json", Findings: []iac.Finding{
			{Resource: "Bucket", Type: "AWS::S3::Bucket", Citation: "164.312(a)(2)(iv)", Issue: "unencrypted", Remediation: "encrypt"},
		}},
		{Path: scan.AccountScope, Findings: []iac.Finding{
			{Resource: iac.TemplateScope, Citation: "164.312(b)", Issue: "No AWS::CloudTrail::Trail is defined.", Remediation: "Configure a trail."},
		}},
	}
	out := captureStdout(t, func() { printScanText(results, false) })

	if !strings.Contains(out, "Account-level") {
		t.Errorf("expected an Account-level section\n%s", out)
	}
	if !strings.Contains(out, "1 on resources, 1 account-level") {
		t.Errorf("summary should report 1 resource + 1 account-level finding\n%s", out)
	}
	if n := strings.Count(out, "No AWS::CloudTrail::Trail is defined."); n != 1 {
		t.Errorf("account-level finding appeared %d times, want 1\n%s", n, out)
	}
}

func TestPrintScanTextCleanReportsNoFindings(t *testing.T) {
	out := captureStdout(t, func() { printScanText(nil, false) })
	if !strings.Contains(out, "No potential HIPAA Security Rule issues found") {
		t.Errorf("expected a clean message, got:\n%s", out)
	}
}
func silenceStdout(t *testing.T) {
	t.Helper()
	original := os.Stdout
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open devnull: %v", err)
	}
	os.Stdout = devnull
	t.Cleanup(func() {
		os.Stdout = original
		devnull.Close()
	})
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// TestRunScanExitCodes pins the exit-code contract that CI and pre-commit gates
// depend on: 0 = no issues or advisory mode, 1 = issues with --fail-on-findings,
// 2 = usage or operational error (including an explicitly named unparseable file).
// reviewResults groups code-review findings by file and carries the line and
// verbatim quote in the locator, so review-code reuses the scan output path.
func TestReviewResultsGroupsByFileWithQuote(t *testing.T) {
	findings := []code.Finding{
		{File: "a.py", Line: 3, Citation: "164.312(e)(1)", Issue: "TLS off", Remediation: "enable", Quote: "verify=False"},
		{File: "a.py", Line: 9, Citation: "164.312(a)(1)", Issue: "secret", Remediation: "vault", Quote: "API_KEY='x'"},
		{File: "b.go", Line: 1, Citation: "164.312(b)", Issue: "log phi", Remediation: "redact", Quote: "log(ssn)"},
	}
	results := reviewResults(findings)
	if len(results) != 2 {
		t.Fatalf("expected 2 files, got %d", len(results))
	}
	if results[0].Path != "a.py" || len(results[0].Findings) != 2 {
		t.Fatalf("expected a.py grouped with 2 findings, got %+v", results)
	}
	if results[0].Findings[0].Resource != "line 3: verify=False" {
		t.Errorf("locator = %q, want \"line 3: verify=False\"", results[0].Findings[0].Resource)
	}
}

func TestRunReviewCodeNeedsPaths(t *testing.T) {
	if got := runReviewCode(nil); got != 2 {
		t.Errorf("runReviewCode(nil) = %d, want 2 (usage error)", got)
	}
}

// -h on a subcommand prints help and exits 0 (not treated as an error), per CLI
// convention.
func TestSubcommandHelpExitsZero(t *testing.T) {
	silenceStdout(t)
	for _, c := range []struct {
		name string
		fn   func([]string) int
	}{
		{"scan", runScan},
		{"review-code", runReviewCode},
		{"report", runReport},
	} {
		if got := c.fn([]string{"-h"}); got != 0 {
			t.Errorf("%s -h = %d, want 0", c.name, got)
		}
	}
}

func TestRunScanExitCodes(t *testing.T) {
	silenceStdout(t)
	gappy := writeTemp(t, "gappy.json", gappyTemplate)
	clean := writeTemp(t, "clean.json", cleanTemplate)
	broken := writeTemp(t, "broken.json", brokenJSON)

	cases := []struct {
		name string
		args []string
		want int
	}{
		{"findings advisory (no flag)", []string{gappy}, 0},
		{"findings gated", []string{"--fail-on-findings", gappy}, 1},
		{"clean gated", []string{"--fail-on-findings", clean}, 0},
		{"explicit unparseable file fails loud", []string{broken}, 2},
		{"no paths", nil, 2},
		{"missing path", []string{filepath.Join(t.TempDir(), "nope.json")}, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := runScan(c.args); got != c.want {
				t.Errorf("runScan(%v) = %d, want %d", c.args, got, c.want)
			}
		})
	}
}

// TestRunReportDispatch covers report rendering from findings JSON: format
// selection, the error paths, and writing to a file. report no longer scans; it
// consumes the JSON that scan and review-code emit.
func TestRunReportDispatch(t *testing.T) {
	silenceStdout(t)
	findings := writeTemp(t, "findings.json",
		`[{"file":"t.yaml","citation":"164.312(a)(2)(iv)","resource":"Data","issue":"no encryption","remediation":"add encryption","verify":""}]`)
	out := filepath.Join(t.TempDir(), "report.csv")

	if code := runReport([]string{"--format", "csv", "--out", out, findings}); code != 0 {
		t.Fatalf("csv report exit = %d, want 0", code)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !strings.Contains(string(data), "Citation,Control,Resource,Issue,Remediation") {
		t.Errorf("csv report missing header: %q", data)
	}
	if !strings.Contains(string(data), "164.312(a)(2)(iv)") {
		t.Errorf("csv report missing the finding: %q", data)
	}

	if code := runReport([]string{"--format", "bogus", findings}); code != 2 {
		t.Errorf("unknown format exit = %d, want 2", code)
	}
	if code := runReport([]string{filepath.Join(t.TempDir(), "nope.json")}); code != 2 {
		t.Errorf("missing input file exit = %d, want 2", code)
	}
}

// report merges multiple findings-JSON inputs into one document, so a scan and a
// review-code run can be combined.
func TestRunReportMergesFiles(t *testing.T) {
	silenceStdout(t)
	infra := writeTemp(t, "infra.json",
		`[{"file":"infra.yaml","citation":"164.312(b)","resource":"(template)","issue":"no trail","remediation":"add a trail","verify":""}]`)
	app := writeTemp(t, "app.json",
		`[{"file":"app.py","citation":"164.312(e)(1)","resource":"line 5: verify=False","issue":"tls off","remediation":"enable","verify":""}]`)
	out := filepath.Join(t.TempDir(), "merged.csv")

	if code := runReport([]string{"--format", "csv", "--out", out, infra, app}); code != 0 {
		t.Fatalf("merged report exit = %d, want 0", code)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "164.312(b)") || !strings.Contains(string(data), "164.312(e)(1)") {
		t.Errorf("merged report missing a source's findings: %q", data)
	}
}

// scan --out FILE writes a report whose format comes from the extension, with no
// pipe. review-code --out shares the same writeReportFile path.
func TestRunScanWritesReport(t *testing.T) {
	silenceStdout(t)
	tmpl := writeTemp(t, "t.json", gappyTemplate)
	out := filepath.Join(t.TempDir(), "report.html")
	if code := runScan([]string{"--out", out, tmpl}); code != 0 {
		t.Fatalf("scan --out exit = %d, want 0", code)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "<!DOCTYPE html>") {
		t.Errorf("expected an HTML report, got:\n%s", data)
	}
	if !strings.Contains(string(data), "164.312") {
		t.Errorf("expected findings in the report, got:\n%s", data)
	}
}

func TestRunScanRejectsUnknownOutExtension(t *testing.T) {
	silenceStdout(t)
	tmpl := writeTemp(t, "t.json", gappyTemplate)
	if code := runScan([]string{"--out", filepath.Join(t.TempDir(), "r.txt"), tmpl}); code != 2 {
		t.Errorf("unknown --out extension exit = %d, want 2", code)
	}
}

func TestBuildVersionNonEmpty(t *testing.T) {
	if buildVersion() == "" {
		t.Error("buildVersion() returned empty string")
	}
}

// An ldflags-injected version takes precedence over build info.
func TestBuildVersionPrefersLdflags(t *testing.T) {
	original := version
	t.Cleanup(func() { version = original })
	version = "v1.2.3"
	if got := buildVersion(); got != "v1.2.3" {
		t.Errorf("buildVersion() = %q, want v1.2.3", got)
	}
}
