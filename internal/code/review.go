package code

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/aws-samples/sample-hipaa-assistant/internal/scan"
)

// SourceExtensions are the application-source file types reviewed for ePHI
// handling. IaC (CloudFormation/Terraform) is handled by the deterministic
// scanner, not here.
var SourceExtensions = map[string]bool{
	".py": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true,
	".go": true, ".java": true, ".rb": true, ".cs": true, ".php": true,
}

// maxFileBytes bounds how much of a file is sent to the model, to keep token
// use and cost predictable. Findings are verified against the same bytes.
const maxFileBytes = 60_000

// Finding is one verified code-review finding: an issue the model identified,
// kept only because its quote is verbatim in the file and its citation is a
// recognized application-code concern.
type Finding struct {
	File        string
	Line        int
	Citation    string
	Issue       string
	Remediation string
	Quote       string
}

// Analyzer reviews one source file and returns the model's raw response (a JSON
// array of findings). The Bedrock-backed implementation lives in bedrock.go; a
// fake is used in tests so the engine is exercised without AWS.
type Analyzer interface {
	Analyze(ctx context.Context, path string, src []byte) (string, error)
}

// Review walks the paths for source files, has the analyzer review each against
// the HIPAA concern checklist, and returns only findings whose quote is
// verbatim in the file and whose citation is a recognized concern — so the
// model can fabricate neither the evidence nor the control it cites. If
// progress is non-nil it is called once per file before that file is reviewed,
// for a caller-supplied progress indicator.
func Review(ctx context.Context, paths []string, a Analyzer, progress func(done, total int, path string)) ([]Finding, error) {
	files, err := scan.Walk(paths, SourceExtensions)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	for i, f := range files {
		if progress != nil {
			progress(i+1, len(files), f.Path)
		}
		src, err := os.ReadFile(f.Path)
		if err != nil {
			return nil, err
		}
		if len(src) > maxFileBytes {
			src = src[:maxFileBytes]
		}
		raw, err := a.Analyze(ctx, f.Path, src)
		if err != nil {
			return nil, fmt.Errorf("review %s: %w", f.Path, err)
		}
		verified, err := parseAndVerify(f.Path, src, raw)
		if err != nil {
			return nil, fmt.Errorf("review %s: %w", f.Path, err)
		}
		findings = append(findings, verified...)
	}
	return findings, nil
}

// parseAndVerify parses the model's JSON findings and keeps only those grounded
// in the file (the quote is a verbatim substring) and in the checklist (the
// citation is a recognized concern). This is the anti-hallucination gate.
func parseAndVerify(path string, src []byte, raw string) ([]Finding, error) {
	var parsed []struct {
		Citation    string `json:"citation"`
		Line        int    `json:"line"`
		Quote       string `json:"quote"`
		Issue       string `json:"issue"`
		Remediation string `json:"remediation"`
	}
	if err := json.Unmarshal([]byte(extractJSONArray(raw)), &parsed); err != nil {
		return nil, fmt.Errorf("parse model output: %w", err)
	}

	var out []Finding
	for _, p := range parsed {
		concern, ok := ConcernByCitation(p.Citation)
		if !ok {
			continue // fabricated or out-of-scope citation
		}
		if strings.TrimSpace(p.Quote) == "" || !strings.Contains(string(src), p.Quote) {
			continue // unverifiable evidence: the quote is not verbatim in the file
		}
		out = append(out, Finding{
			File: path, Line: p.Line, Citation: concern.Citation,
			Issue: p.Issue, Remediation: p.Remediation, Quote: p.Quote,
		})
	}
	return out, nil
}

// extractJSONArray returns the outermost [...] in s, tolerating a model that
// wraps the array in prose or ```json fences. If none is found, s is returned
// unchanged so json.Unmarshal surfaces a clear error.
func extractJSONArray(s string) string {
	start := strings.Index(s, "[")
	end := strings.LastIndex(s, "]")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}
