// Package scan walks files and directories, runs the IaC scanner over each
// recognized template, and aggregates the findings. It is the engine behind the
// CLI's shift-left use: a pre-commit hook or CI job passes the changed files,
// and scan reports the potential HIPAA Security Rule issues in them.
package scan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
)

// Result holds the findings for one scanned file.
type Result struct {
	Path     string
	Findings []iac.Finding
}

// ResultBuilder groups findings by file path, preserving first-seen order, into
// []Result. It is the shared shape behind reconstructing results from findings
// JSON (ParseJSON) and from code-review findings (the CLI's reviewResults).
type ResultBuilder struct {
	order  []string
	byPath map[string][]iac.Finding
}

// NewResultBuilder returns an empty ResultBuilder.
func NewResultBuilder() *ResultBuilder {
	return &ResultBuilder{byPath: map[string][]iac.Finding{}}
}

// Add records a finding under path, tracking first-seen path order.
func (b *ResultBuilder) Add(path string, f iac.Finding) {
	if _, seen := b.byPath[path]; !seen {
		b.order = append(b.order, path)
	}
	b.byPath[path] = append(b.byPath[path], f)
}

// Results returns one Result per path, in first-seen order.
func (b *ResultBuilder) Results() []Result {
	results := make([]Result, 0, len(b.order))
	for _, path := range b.order {
		results = append(results, Result{Path: path, Findings: b.byPath[path]})
	}
	return results
}

var iacExtensions = map[string]bool{".tf": true, ".json": true, ".yaml": true, ".yml": true}

// skipDirs are directories not worth walking: version control, dependencies,
// and build/output trees, which hold generated or third-party code rather than
// the source under review. A directory the caller names explicitly is always
// walked even if its name is here (see Walk), so `scan cdk.out/` still works.
var skipDirs = map[string]bool{
	".git": true, ".terraform": true, "node_modules": true, "vendor": true,
	"cdk.out": true, "build": true, "dist": true, "target": true,
	".venv": true, "venv": true, "__pycache__": true,
	".aws-sam": true, ".serverless": true, ".next": true,
	".pytest_cache": true, ".mypy_cache": true, ".ruff_cache": true,
}

// File is a path to scan, tagged with how it was supplied. An explicitly named
// file that fails to parse is a hard error (the user asked for it), while a file
// discovered by walking a directory is skipped silently so a directory of mixed
// content scans cleanly.
type File struct {
	Path     string
	Explicit bool
}

// Walk expands the given paths into files: each explicitly named file passes
// through (Explicit true, regardless of extension), and each directory is walked
// for files whose lowercased extension is in exts (Explicit false), skipping
// noise directories. It is shared by IaC scanning and source-code review, which
// pass different extension sets.
func Walk(paths []string, exts map[string]bool) ([]File, error) {
	var files []File
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, File{Path: p, Explicit: true})
			continue
		}
		walkErr := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// Skip noise directories, but never the root the caller named,
				// so pointing directly at one (e.g. `scan cdk.out/`) still works.
				if filepath.Clean(path) != filepath.Clean(p) && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if exts[strings.ToLower(filepath.Ext(path))] {
				files = append(files, File{Path: path, Explicit: false})
			}
			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}
	return files, nil
}

// AccountScope is the Result.Path used for account-level findings (for example
// audit controls) that Paths has deduplicated across all scanned files. Every
// consumer (the human summary, JSON, and the report) reads the same Paths
// output, so they agree on what was found.
const AccountScope = "(account-level)"

// Paths scans the given files and directories and returns, for each file, its
// resource-level findings, plus a single trailing Result (path AccountScope)
// holding account-level findings deduplicated across all files. It also returns
// reviewed: the number of files actually parsed as IaC, so a caller can tell
// "no template was found" (reviewed == 0) apart from "templates were reviewed
// and were clean" — a clean pass and an empty directory must never look alike.
//
// A directory-walked file that does not parse as IaC is skipped; an explicitly
// named file that does not parse is returned as an error, so a typo'd template
// can never look like a clean pass. Findings are advisory and cited; this never
// determines compliance.
func Paths(paths []string) (results []Result, reviewed int, err error) {
	files, err := Walk(paths, iacExtensions)
	if err != nil {
		return nil, 0, err
	}
	var account []iac.Finding
	accountSeen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f.Path)
		if err != nil {
			return nil, 0, err
		}
		findings, err := iac.ScanIaC(data)
		if err != nil {
			if f.Explicit {
				return nil, 0, fmt.Errorf("scan %s: %w", f.Path, err)
			}
			continue // discovered file, not parseable as IaC; skip
		}
		reviewed++
		var resourceLevel []iac.Finding
		for _, fd := range findings {
			if fd.Resource == iac.TemplateScope {
				if key := fd.Citation + "|" + fd.Issue; !accountSeen[key] {
					accountSeen[key] = true
					account = append(account, fd)
				}
				continue
			}
			resourceLevel = append(resourceLevel, fd)
		}
		if len(resourceLevel) > 0 {
			results = append(results, Result{Path: f.Path, Findings: resourceLevel})
		}
	}
	if len(account) > 0 {
		results = append(results, Result{Path: AccountScope, Findings: account})
	}
	return results, reviewed, nil
}
