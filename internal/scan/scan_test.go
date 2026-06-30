package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

const cfnGaps = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{}}}}`
const cfnClean = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{},"VersioningConfiguration":{"Status":"Enabled"}}},"T":{"Type":"AWS::CloudTrail::Trail","Properties":{"EnableLogFileValidation":true,"IsMultiRegionTrail":true,"CloudWatchLogsLogGroupArn":"arn:x","KMSKeyId":"arn:x"}}}}`
const tfGaps = "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false\n}\n"
const notIaC = `{"name":"my-package","version":"1.0.0"}`

// Walk skips build-output and dependency directories when they appear nested
// during a recursive walk, so review-code and scan don't wander into generated
// code (e.g. cdk.out under a project root).
func TestWalkSkipsNoiseDirs(t *testing.T) {
	dir := t.TempDir()
	exts := map[string]bool{".py": true}
	src := write(t, dir, "main.py", "x = 1\n")
	noise := filepath.Join(dir, "build", "cdk.out", "asset.abc")
	if err := os.MkdirAll(noise, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, noise, "handler.py", "y = 2\n")

	files, err := Walk([]string{dir}, exts)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(files) != 1 || files[0].Path != src {
		t.Fatalf("expected only %s, got %+v", src, files)
	}
}

// A noise directory named directly by the caller is still walked, so the
// documented `scan cdk.out/` workflow keeps working.
func TestWalkDoesNotSkipNamedRoot(t *testing.T) {
	dir := t.TempDir()
	cdkOut := filepath.Join(dir, "cdk.out")
	if err := os.MkdirAll(cdkOut, 0o755); err != nil {
		t.Fatal(err)
	}
	tmpl := write(t, cdkOut, "Stack.template.json", cfnGaps)

	files, err := Walk([]string{cdkOut}, iacExtensions)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(files) != 1 || files[0].Path != tmpl {
		t.Fatalf("expected the template in the named cdk.out root, got %+v", files)
	}
}

// ParseJSON is the inverse of JSON: JSON -> ParseJSON -> JSON round-trips
// identically, covering both resource and account-level findings.
// ParseJSON accepts more than one concatenated JSON array, so piping both
// review-infra and review-code into report merges their findings.
func TestParseJSONMergesConcatenatedArrays(t *testing.T) {
	infra := `[{"file":"infra.yaml","citation":"164.312(b)","resource":"(template)","issue":"no trail","remediation":"x","verify":""}]`
	code := `[{"file":"app.py","citation":"164.312(e)(1)","resource":"line 5: verify=False","issue":"tls off","remediation":"y","verify":""}]`
	results, err := ParseJSON([]byte(infra + "\n" + code + "\n"))
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	total := 0
	files := map[string]bool{}
	for _, r := range results {
		total += len(r.Findings)
		files[r.Path] = true
	}
	if total != 2 || !files["infra.yaml"] || !files["app.py"] {
		t.Fatalf("expected merged findings from both arrays, got %+v", results)
	}
}

func TestParseJSONRoundTrips(t *testing.T) {
	dir := t.TempDir()
	gappy := write(t, dir, "t.json", cfnGaps)
	results, _, err := Paths([]string{gappy})
	if err != nil {
		t.Fatalf("Paths: %v", err)
	}
	js, err := JSON(results)
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	parsed, err := ParseJSON([]byte(js))
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	again, err := JSON(parsed)
	if err != nil {
		t.Fatalf("JSON (re-serialize): %v", err)
	}
	if again != js {
		t.Errorf("round-trip mismatch:\n--- original ---\n%s\n--- re-serialized ---\n%s", js, again)
	}
}

func TestPathsScansDirectorySkippingNonIaC(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "bad.json", cfnGaps)
	write(t, dir, "good.json", cfnClean)
	write(t, dir, "main.tf", tfGaps)
	write(t, dir, "package.json", notIaC)
	write(t, dir, "config.yaml", "version: 2\nsomething: else\n")

	results, _, err := Paths([]string{dir})
	if err != nil {
		t.Fatalf("Paths: %v", err)
	}

	flagged := map[string]bool{}
	for _, r := range results {
		if len(r.Findings) == 0 {
			t.Errorf("%s reported with no findings", r.Path)
		}
		flagged[filepath.Base(r.Path)] = true
	}
	if !flagged["bad.json"] {
		t.Error("expected bad.json (unencrypted bucket) to be flagged")
	}
	if !flagged["main.tf"] {
		t.Error("expected main.tf (unencrypted db) to be flagged")
	}
	for _, skip := range []string{"good.json", "package.json", "config.yaml"} {
		if flagged[skip] {
			t.Errorf("did not expect %s to be flagged", skip)
		}
	}
}

func TestPathsSingleFile(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "tpl.json", cfnGaps)
	results, _, err := Paths([]string{path})
	if err != nil {
		t.Fatalf("Paths: %v", err)
	}
	var resourceFindings, accountFindings int
	for _, r := range results {
		if r.Path == AccountScope {
			accountFindings += len(r.Findings)
		} else {
			resourceFindings += len(r.Findings)
		}
	}
	if resourceFindings == 0 {
		t.Error("expected a resource-level finding (unencrypted bucket)")
	}
	if accountFindings == 0 {
		t.Error("expected an account-level finding (no CloudTrail)")
	}
}

// Account-level findings (the audit-controls check) are deduplicated across all
// scanned files into a single AccountScope result, so scan, report, and the
// machine formats all agree.
func TestPathsDeduplicatesAccountLevelFindings(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", cfnGaps)
	write(t, dir, "b.json", cfnGaps)
	write(t, dir, "c.json", cfnGaps)

	results, _, err := Paths([]string{dir})
	if err != nil {
		t.Fatalf("Paths: %v", err)
	}
	account := 0
	for _, r := range results {
		if r.Path == AccountScope {
			account = len(r.Findings)
		}
	}
	if account != 1 {
		t.Errorf("expected the account-level audit finding deduplicated to 1 across 3 files, got %d", account)
	}
}

func TestPathsMissingPathErrors(t *testing.T) {
	if _, _, err := Paths([]string{filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Error("expected an error for a missing path")
	}
}

// An explicitly named file that does not parse as IaC must fail loudly, so a
// typo'd template can never be reported as a clean pass.
func TestPathsExplicitUnparseableFileErrors(t *testing.T) {
	dir := t.TempDir()
	broken := write(t, dir, "broken.json", `{"Resorces":{"B":{"Type":"AWS::S3::Bucket"}}}`)
	if _, _, err := Paths([]string{broken}); err == nil {
		t.Error("expected an error for an explicitly named unparseable template")
	}
}

// The same unparseable file, when discovered by walking a directory, is skipped
// silently so mixed-content directories still scan cleanly.
func TestPathsDiscoveredUnparseableFileSkipped(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "broken.json", `{"Resorces":{"B":{"Type":"AWS::S3::Bucket"}}}`)
	write(t, dir, "good.json", cfnGaps)
	results, _, err := Paths([]string{dir})
	if err != nil {
		t.Fatalf("Paths over a directory should skip unparseable files, got: %v", err)
	}
	for _, r := range results {
		if filepath.Base(r.Path) == "broken.json" {
			t.Error("broken.json should have been skipped, not reported")
		}
	}
}
