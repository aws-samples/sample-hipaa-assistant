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
const cfnClean = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{}}},"T":{"Type":"AWS::CloudTrail::Trail","Properties":{}}}}`
const tfGaps = "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false\n}\n"
const notIaC = `{"name":"my-package","version":"1.0.0"}`

func TestPathsScansDirectorySkippingNonIaC(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "bad.json", cfnGaps)
	write(t, dir, "good.json", cfnClean)
	write(t, dir, "main.tf", tfGaps)
	write(t, dir, "package.json", notIaC)
	write(t, dir, "config.yaml", "version: 2\nsomething: else\n")

	results, err := Paths([]string{dir})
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
	results, err := Paths([]string{path})
	if err != nil {
		t.Fatalf("Paths: %v", err)
	}
	if len(results) != 1 || len(results[0].Findings) == 0 {
		t.Errorf("expected findings for the single file, got %v", results)
	}
}

func TestPathsMissingPathErrors(t *testing.T) {
	if _, err := Paths([]string{filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Error("expected an error for a missing path")
	}
}

// An explicitly named file that does not parse as IaC must fail loudly, so a
// typo'd template can never be reported as a clean pass.
func TestPathsExplicitUnparseableFileErrors(t *testing.T) {
	dir := t.TempDir()
	broken := write(t, dir, "broken.json", `{"Resorces":{"B":{"Type":"AWS::S3::Bucket"}}}`)
	if _, err := Paths([]string{broken}); err == nil {
		t.Error("expected an error for an explicitly named unparseable template")
	}
}

// The same unparseable file, when discovered by walking a directory, is skipped
// silently so mixed-content directories still scan cleanly.
func TestPathsDiscoveredUnparseableFileSkipped(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "broken.json", `{"Resorces":{"B":{"Type":"AWS::S3::Bucket"}}}`)
	write(t, dir, "good.json", cfnGaps)
	results, err := Paths([]string{dir})
	if err != nil {
		t.Fatalf("Paths over a directory should skip unparseable files, got: %v", err)
	}
	for _, r := range results {
		if filepath.Base(r.Path) == "broken.json" {
			t.Error("broken.json should have been skipped, not reported")
		}
	}
}
