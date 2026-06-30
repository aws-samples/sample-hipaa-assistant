package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/code"
	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
	"github.com/aws-samples/sample-hipaa-assistant/internal/scan"
)

const (
	gappyTemplate = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{}}}}`
	cleanTemplate = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{},"VersioningConfiguration":{"Status":"Enabled"}}},"T":{"Type":"AWS::CloudTrail::Trail","Properties":{"EnableLogFileValidation":true,"IsMultiRegionTrail":true,"CloudWatchLogsLogGroupArn":"arn:x","KMSKeyId":"arn:x"}}}}`
	brokenJSON    = `{"Resorces":{"B":{"Type":"AWS::S3::Bucket"}}}`
)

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

// -h on a subcommand prints help and exits 0 (not treated as an error), per CLI
// convention.
func TestSubcommandHelpExitsZero(t *testing.T) {
	silenceStdout(t)
	for _, c := range []struct {
		name string
		fn   func([]string) int
	}{
		{"review-infra", runReviewInfra},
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
		{"missing path", []string{filepath.Join(t.TempDir(), "nope.json")}, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := runReviewInfra(c.args); got != c.want {
				t.Errorf("runReviewInfra(%v) = %d, want %d", c.args, got, c.want)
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
	if !strings.Contains(string(data), "Citation,Control,Resource,Issue,Recommendation") {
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
	if code := runReviewInfra([]string{"--out", out, tmpl}); code != 0 {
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
	if code := runReviewInfra([]string{"--out", filepath.Join(t.TempDir(), "r.txt"), tmpl}); code != 2 {
		t.Errorf("unknown --out extension exit = %d, want 2", code)
	}
}

// printHuman leads with the resource and the gap, shows the remediation, and
// cites the control with a verify link to the verbatim eCFR (no paraphrase).
func TestPrintHuman(t *testing.T) {
	results := []scan.Result{
		{Path: "infra.yaml", Findings: []iac.Finding{
			{Resource: "PatientData", Type: "AWS::S3::Bucket", Citation: "164.312(a)(2)(iv)", Issue: "sets no BucketEncryption", Remediation: "add SSE-KMS"},
		}},
		{Path: scan.AccountScope, Findings: []iac.Finding{
			{Resource: iac.TemplateScope, Citation: "164.312(b)", Issue: "no CloudTrail trail", Remediation: "configure a trail"},
		}},
	}
	var b strings.Builder
	printHuman(&b, results, reviewScope{reviewed: 1, noun: "CloudFormation or Terraform"})
	out := b.String()
	for _, want := range []string{
		"Reviewed 1 file; 2 potential issues to review",
		"[1] PatientData (AWS::S3::Bucket): sets no BucketEncryption",
		"Recommendation: add SSE-KMS",
		"HIPAA Security Rule 164.312(a)(2)(iv) (Encryption and decryption)",
		"Verify: https://www.ecfr.gov",
		"Account-level",
		"[2] no CloudTrail trail",
		catalog.BAAReminder,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("human output missing %q\n---\n%s", want, out)
		}
	}
}

// With nothing reviewed, the summary must make clear that no template was found,
// so an empty directory never reads like a clean compliance pass.
func TestPrintHumanNothingReviewed(t *testing.T) {
	var b strings.Builder
	printHuman(&b, nil, reviewScope{reviewed: 0, noun: "CloudFormation or Terraform", paths: []string{"."}, hint: "Point it at path/to/your/infra"})
	out := b.String()
	for _, want := range []string{"Reviewed 0 files", "no CloudFormation or Terraform files found", "the current directory", "Point it at path/to/your/infra"} {
		if !strings.Contains(out, want) {
			t.Errorf("nothing-reviewed output missing %q\n---\n%s", want, out)
		}
	}
}

// With files reviewed but no findings, the summary says how many were reviewed
// (distinct from finding nothing because nothing was looked at).
func TestPrintHumanReviewedButClean(t *testing.T) {
	var b strings.Builder
	printHuman(&b, nil, reviewScope{reviewed: 3, noun: "CloudFormation or Terraform"})
	out := b.String()
	for _, want := range []string{"Reviewed 3 files", "no potential HIPAA Security Rule issues found"} {
		if !strings.Contains(out, want) {
			t.Errorf("reviewed-but-clean output missing %q\n---\n%s", want, out)
		}
	}
}

// install-mcp merges the hipaa-assistant entry into an existing config without
// dropping other servers.
func TestWriteMCPConfigMerges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers":{"other":{"command":"x"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	server := map[string]any{"command": "/abs/hipaa-assistant", "args": []string{"mcp"}}
	if code := writeMCPConfig(path, server); code != 0 {
		t.Fatalf("writeMCPConfig exit = %d, want 0", code)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("written config is not valid JSON: %v", err)
	}
	servers, _ := cfg["mcpServers"].(map[string]any)
	if _, ok := servers["other"]; !ok {
		t.Errorf("merge dropped the existing 'other' server: %s", data)
	}
	h, ok := servers["hipaa-assistant"].(map[string]any)
	if !ok || h["command"] != "/abs/hipaa-assistant" {
		t.Errorf("hipaa-assistant entry not written correctly: %s", data)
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

// parseFlags must accept flags before, after, or interspersed with the path so
// "review-infra <path> --out report.html" works as well as flags-first.
func TestParseFlagsInterspersed(t *testing.T) {
	for _, args := range [][]string{
		{"--out", "r.html", "infra/"},           // flags first
		{"infra/", "--out", "r.html"},           // path first
		{"infra/", "--json", "--out", "r.html"}, // interspersed
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		out := fs.String("out", "", "")
		_ = fs.Bool("json", false, "")
		pos, err := parseFlags(fs, args)
		if err != nil {
			t.Fatalf("args %v: %v", args, err)
		}
		if len(pos) != 1 || pos[0] != "infra/" {
			t.Errorf("args %v: positionals = %v, want [infra/]", args, pos)
		}
		if *out != "r.html" {
			t.Errorf("args %v: --out = %q, want r.html", args, *out)
		}
	}
}
