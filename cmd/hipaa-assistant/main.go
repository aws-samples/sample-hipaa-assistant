// Command hipaa-assistant serves CFR-grounded HIPAA Security Rule guidance.
//
// It provides cited guidance, not legal advice, and does not guarantee HIPAA
// compliance.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"runtime/debug"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
	"github.com/aws-samples/sample-hipaa-assistant/internal/mcp"
	"github.com/aws-samples/sample-hipaa-assistant/internal/report"
	"github.com/aws-samples/sample-hipaa-assistant/internal/retrieval"
	"github.com/aws-samples/sample-hipaa-assistant/internal/scan"
)

const disclaimer = "Guidance only. Not legal advice; does not guarantee HIPAA compliance."

// version may be set at build time via -ldflags "-X main.version=...". When it
// is empty (for example after `go install ...@latest`), buildVersion derives it
// from the embedded Go build info instead.
var version = ""

// buildVersion reports the binary's version, preferring an ldflags-injected
// value, then the installed module version, then the VCS revision.
func buildVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	revision, dirty := "", ""
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			if setting.Value == "true" {
				dirty = "-dirty"
			}
		}
	}
	if revision != "" {
		if len(revision) > 12 {
			revision = revision[:12]
		}
		return "dev+" + revision + dirty
	}
	return "dev"
}

const usage = `hipaa-assistant - CFR-grounded HIPAA Security Rule guidance

Usage:
  hipaa-assistant mcp                Run the MCP server over stdio for Kiro or another MCP client such as Claude
  hipaa-assistant scan [--fail-on-findings] <file|dir>...   Scan CloudFormation/Terraform for potential HIPAA issues
  hipaa-assistant report [--format html|md|csv] [--out f] <file|dir>...   Generate a compliance report
  hipaa-assistant version            Print the version

Guidance only. Not legal advice; does not guarantee HIPAA compliance.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Println("hipaa-assistant", buildVersion())
	case "mcp":
		mcp.Version = buildVersion()
		server := mcp.New(cfr.NewClient(), retrieval.NewLexical(catalog.Controls()))
		if err := server.Run(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
			os.Exit(1)
		}
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "report":
		os.Exit(runReport(os.Args[2:]))
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

// runScan scans the given files/directories and returns a process exit code:
// 0 = no issues (or advisory mode), 1 = issues found with --fail-on-findings,
// 2 = usage or operational error.
func runScan(args []string) int {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	failOnFindings := flags.Bool("fail-on-findings", false,
		"exit non-zero (1) when potential issues are found; for CI and pre-commit gates")
	verbose := flags.Bool("verbose", false,
		"include the full issue, remediation, and verify link for each finding")
	format := flags.String("format", "text", "output format: text, json, or sarif")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	paths := flags.Args()
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "usage: hipaa-assistant scan [--fail-on-findings] [--verbose] [--format text|json|sarif] <file|dir>...")
		return 2
	}

	results, err := scan.Paths(paths)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}

	switch *format {
	case "text", "":
		printScanText(results, *verbose)
	case "json":
		out, err := scan.JSON(results)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
			return 2
		}
		fmt.Println(out)
	case "sarif":
		out, err := scan.SARIF(results, buildVersion())
		if err != nil {
			fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
			return 2
		}
		fmt.Println(out)
	default:
		fmt.Fprintf(os.Stderr, "hipaa-assistant: unknown format %q (use text, json, or sarif)\n", *format)
		return 2
	}

	if scanHasFindings(results) && *failOnFindings {
		return 1
	}
	return 0
}

// scanHasFindings reports whether any scanned file produced a finding.
func scanHasFindings(results []scan.Result) bool {
	for _, r := range results {
		if len(r.Findings) > 0 {
			return true
		}
	}
	return false
}

// printScanText renders scan results: a summary line, resource-level findings
// grouped by file, then account-level findings (for example audit controls)
// collapsed to one entry each. Returns whether any findings were present.
func printScanText(results []scan.Result, verbose bool) bool {
	fmt.Println(disclaimer)

	type fileGroup struct {
		path     string
		findings []iac.Finding
	}
	var files []fileGroup
	var account []iac.Finding
	accountSeen := map[string]bool{}
	resourceCount, accountCount := 0, 0

	for _, r := range results {
		var resourceLevel []iac.Finding
		for _, f := range r.Findings {
			if f.Resource == iac.TemplateScope {
				if key := f.Citation + "|" + f.Issue; !accountSeen[key] {
					accountSeen[key] = true
					account = append(account, f)
					accountCount++
				}
				continue
			}
			resourceLevel = append(resourceLevel, f)
			resourceCount++
		}
		if len(resourceLevel) > 0 {
			files = append(files, fileGroup{r.Path, resourceLevel})
		}
	}

	if resourceCount+accountCount == 0 {
		fmt.Println("\nNo potential HIPAA Security Rule issues found. This is not a guarantee of compliance.")
		fmt.Println("\n" + catalog.BAAReminder)
		return false
	}

	fmt.Printf("\n%d potential issue(s) across %d file(s): %d on resources, %d account-level.\n",
		resourceCount+accountCount, len(results), resourceCount, accountCount)
	if !verbose {
		fmt.Println("Re-run with --verbose for full remediation and citation links, or `hipaa-assistant report <path>` for a shareable document.")
	}

	for _, g := range files {
		fmt.Printf("\n%s\n", g.path)
		for _, f := range g.findings {
			printFinding(f, verbose)
		}
	}
	if len(account) > 0 {
		fmt.Printf("\nAccount-level\n")
		for _, f := range account {
			printFinding(f, verbose)
		}
	}

	fmt.Println("\n" + catalog.BAAReminder)
	return true
}

// printFinding prints one finding: a compact single line by default, or the
// full issue/remediation/verify block with --verbose. Account-level findings
// (template scope) are printed without a resource label.
func printFinding(f iac.Finding, verbose bool) {
	label := f.Resource
	if f.Resource == iac.TemplateScope {
		label = ""
	} else if f.Type != "" {
		label = f.Resource + " (" + f.Type + ")"
	}

	if !verbose {
		if label == "" {
			fmt.Printf("  [%s] %s\n", f.Citation, f.Issue)
		} else {
			fmt.Printf("  [%s] %s — %s\n", f.Citation, label, f.Issue)
		}
		return
	}

	if label == "" {
		fmt.Printf("  [%s]\n    Issue: %s\n    Remediation: %s\n", f.Citation, f.Issue, f.Remediation)
	} else {
		fmt.Printf("  [%s] %s\n    Issue: %s\n    Remediation: %s\n", f.Citation, label, f.Issue, f.Remediation)
	}
	if _, ok := catalog.ByCitation(f.Citation); ok {
		fmt.Printf("    Verify: %s\n", cfr.CitationSourceURL(f.Citation))
	}
}

// runReport scans the given paths and writes a compliance report in the chosen
// format (html, md, or csv) to a file or stdout.
func runReport(args []string) int {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	format := flags.String("format", "html", "report format: html, md, or csv")
	outPath := flags.String("out", "", "write the report to this file instead of stdout")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	paths := flags.Args()
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "usage: hipaa-assistant report [--format html|md|csv] [--out file] <file|dir>...")
		return 2
	}

	results, err := scan.Paths(paths)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}
	items := reportItems(results)

	ctx := context.Background()
	var output string
	switch *format {
	case "html":
		output, err = report.HTML(ctx, items, cfr.NewClient())
	case "md", "markdown":
		output, err = report.Markdown(ctx, items, cfr.NewClient())
	case "csv":
		output, err = report.CSV(items)
	default:
		fmt.Fprintln(os.Stderr, "hipaa-assistant: unknown --format", *format, "(use html, md, or csv)")
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}

	if *outPath == "" {
		fmt.Print(output)
		return 0
	}
	if err := os.WriteFile(*outPath, []byte(output), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}
	fmt.Fprintln(os.Stderr, "wrote", *outPath)
	return 0
}

func reportItems(results []scan.Result) []report.Item {
	var items []report.Item
	for _, result := range results {
		for _, f := range result.Findings {
			source := result.Path + ": " + f.Resource
			if f.Type != "" {
				source += " (" + f.Type + ")"
			}
			items = append(items, report.Item{
				Source:      source,
				Citation:    f.Citation,
				Issue:       f.Issue,
				Remediation: f.Remediation,
			})
		}
	}
	return items
}
