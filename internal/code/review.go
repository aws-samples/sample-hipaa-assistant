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

// Review has the analyzer check each source file under paths against the HIPAA
// concern checklist, returning only findings whose quote is verbatim in the file
// and whose citation is a recognized concern (so the model can fabricate neither
// the evidence nor the control). It also returns reviewed: the number of source
// files looked at, so a caller can tell "no source was found" from "source was
// reviewed and was clean". A file whose response is not parseable findings JSON
// is skipped and its path returned in skipped (never a silent clean pass); read
// or analyzer errors are returned as err. progress, if non-nil, is called once
// per file before review.
func Review(ctx context.Context, paths []string, a Analyzer, progress func(done, total int, path string)) (findings []Finding, reviewed int, skipped []string, err error) {
	files, err := scan.Walk(paths, SourceExtensions)
	if err != nil {
		return nil, 0, nil, err
	}
	for i, f := range files {
		if progress != nil {
			progress(i+1, len(files), f.Path)
		}
		src, err := os.ReadFile(f.Path)
		if err != nil {
			return nil, 0, nil, err
		}
		if len(src) > maxFileBytes {
			src = src[:maxFileBytes]
		}
		raw, err := a.Analyze(ctx, f.Path, src)
		if err != nil {
			return nil, 0, nil, fmt.Errorf("review %s: %w", f.Path, err)
		}
		reviewed++
		verified, perr := parseAndVerify(f.Path, src, raw)
		if perr != nil {
			skipped = append(skipped, f.Path)
			continue
		}
		findings = append(findings, verified...)
	}
	return findings, reviewed, skipped, nil
}

// rawFinding is one finding as the model returns it, before verification.
type rawFinding struct {
	Citation    string `json:"citation"`
	Line        int    `json:"line"`
	Quote       string `json:"quote"`
	Issue       string `json:"issue"`
	Remediation string `json:"remediation"`
}

// parseAndVerify parses the model's JSON findings and keeps only those grounded
// in the file (the quote is a verbatim substring) and in the checklist (the
// citation is a recognized concern). This is the anti-hallucination gate.
func parseAndVerify(path string, src []byte, raw string) ([]Finding, error) {
	parsed, err := extractFindings(raw)
	if err != nil {
		return nil, err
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

// extractFindings pulls the JSON findings array out of a model response, which
// in practice may be wrapped in markdown fences, prose, or an object. It returns
// the first bracketed span that parses as a findings array (empty means no
// findings), and errors only when none parses, so the caller skips that file
// rather than trust an empty result.
func extractFindings(raw string) ([]rawFinding, error) {
	s := stripCodeFences(raw)
	if fs, ok := tryUnmarshalFindings(s); ok {
		return fs, nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '[' {
			continue
		}
		if end := matchClosingBracket(s, i); end > i {
			if fs, ok := tryUnmarshalFindings(s[i : end+1]); ok {
				return fs, nil
			}
		}
	}
	return nil, fmt.Errorf("no JSON findings array in model output")
}

func tryUnmarshalFindings(s string) ([]rawFinding, bool) {
	var fs []rawFinding
	if json.Unmarshal([]byte(strings.TrimSpace(s)), &fs) != nil {
		return nil, false
	}
	return fs, true
}

// matchClosingBracket returns the index of the ']' that closes the '[' at
// start, respecting JSON string literals and escapes, or -1 if unbalanced.
func matchClosingBracket(s string, start int) int {
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// stripCodeFences removes a leading ```... fence line and a trailing ``` when
// the model wraps its output in a markdown code block.
func stripCodeFences(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = s[nl+1:]
		}
		s = strings.TrimSuffix(strings.TrimSpace(s), "```")
	}
	return strings.TrimSpace(s)
}
