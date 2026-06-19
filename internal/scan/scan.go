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

var iacExtensions = map[string]bool{".tf": true, ".json": true, ".yaml": true, ".yml": true}

var skipDirs = map[string]bool{".git": true, ".terraform": true, "node_modules": true, "vendor": true}

// file is one path to scan, tagged with how it was supplied. An explicitly
// named file that fails to parse is a hard error (the user asked for it), while
// a file discovered by walking a directory is skipped silently so a directory
// of mixed content scans cleanly.
type file struct {
	path     string
	explicit bool
}

// AccountScope is the Result.Path used for account-level findings (for example
// audit controls) that Paths has deduplicated across all scanned files. Every
// consumer — text, JSON, SARIF, and the report — reads the same Paths output,
// so they agree on what was found.
const AccountScope = "(account-level)"

// Paths scans the given files and directories and returns, for each file, its
// resource-level findings, plus a single trailing Result (path AccountScope)
// holding account-level findings deduplicated across all files. A
// directory-walked file that does not parse as IaC is skipped; an explicitly
// named file that does not parse is returned as an error, so a typo'd template
// can never look like a clean pass. Findings are advisory and cited; this never
// determines compliance.
func Paths(paths []string) ([]Result, error) {
	files, err := gather(paths)
	if err != nil {
		return nil, err
	}
	var results []Result
	var account []iac.Finding
	accountSeen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if err != nil {
			return nil, err
		}
		findings, err := iac.ScanIaC(data)
		if err != nil {
			if f.explicit {
				return nil, fmt.Errorf("scan %s: %w", f.path, err)
			}
			continue // discovered file, not parseable as IaC; skip
		}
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
			results = append(results, Result{Path: f.path, Findings: resourceLevel})
		}
	}
	if len(account) > 0 {
		results = append(results, Result{Path: AccountScope, Findings: account})
	}
	return results, nil
}

// gather expands directories (by IaC file extension, skipping noise directories,
// each marked non-explicit) and passes explicitly named files through marked
// explicit.
func gather(paths []string) ([]file, error) {
	var files []file
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, file{path: p, explicit: true})
			continue
		}
		walkErr := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if iacExtensions[strings.ToLower(filepath.Ext(path))] {
				files = append(files, file{path: path, explicit: false})
			}
			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}
	return files, nil
}
