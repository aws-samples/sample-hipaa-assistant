// Package scan walks files and directories, runs the IaC scanner over each
// recognized template, and aggregates the findings. It is the engine behind the
// CLI's shift-left use: a pre-commit hook or CI job passes the changed files,
// and scan reports the potential HIPAA Security Rule issues in them.
package scan

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gitlab.aws.dev/lralic/sample-hipaa-assistant/internal/iac"
)

// Result holds the findings for one scanned file.
type Result struct {
	Path     string
	Findings []iac.Finding
}

var iacExtensions = map[string]bool{".tf": true, ".json": true, ".yaml": true, ".yml": true}

var skipDirs = map[string]bool{".git": true, ".terraform": true, "node_modules": true, "vendor": true}

// Paths scans the given files and directories and returns, for each file that
// produced findings, its path and findings. Files that do not parse as IaC are
// skipped so a directory of mixed content scans cleanly. Findings are advisory
// and cited; this never determines compliance.
func Paths(paths []string) ([]Result, error) {
	files, err := gather(paths)
	if err != nil {
		return nil, err
	}
	var results []Result
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		findings, err := iac.ScanIaC(data)
		if err != nil {
			continue // not parseable as IaC; skip
		}
		if len(findings) > 0 {
			results = append(results, Result{Path: file, Findings: findings})
		}
	}
	return results, nil
}

// gather expands directories (by IaC file extension, skipping noise directories)
// and passes explicitly named files through unchanged.
func gather(paths []string) ([]string, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, p)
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
				files = append(files, path)
			}
			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}
	return files, nil
}
