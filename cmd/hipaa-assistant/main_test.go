package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	gappyTemplate = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{}}}}`
	cleanTemplate = `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{}}},"T":{"Type":"AWS::CloudTrail::Trail","Properties":{}}}}`
	brokenJSON    = `{"Resorces":{"B":{"Type":"AWS::S3::Bucket"}}}`
)

// silenceStdout redirects os.Stdout to /dev/null for the duration of a test so
// the CLI's normal output does not clutter `go test` output.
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

// TestRunReportDispatch covers format selection, the error paths, and writing to
// a file. CSV is used for the findings case because it needs no network; the
// empty-findings path also avoids the live eCFR fetch.
func TestRunReportDispatch(t *testing.T) {
	silenceStdout(t)
	gappy := writeTemp(t, "gappy.json", gappyTemplate)
	out := filepath.Join(t.TempDir(), "report.csv")

	if code := runReport([]string{"--format", "csv", "--out", out, gappy}); code != 0 {
		t.Fatalf("csv report exit = %d, want 0", code)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !strings.Contains(string(data), "Source,Citation,Control") {
		t.Errorf("csv report missing header: %q", data)
	}

	if code := runReport([]string{"--format", "bogus", gappy}); code != 2 {
		t.Errorf("unknown format exit = %d, want 2", code)
	}
	if code := runReport(nil); code != 2 {
		t.Errorf("no-paths exit = %d, want 2", code)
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
