// Command hipaa-assistant serves CFR-grounded HIPAA Security Rule guidance.
//
// It provides cited guidance, not legal advice, and does not guarantee HIPAA
// compliance.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
	"github.com/aws-samples/sample-hipaa-assistant/internal/code"
	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
	"github.com/aws-samples/sample-hipaa-assistant/internal/mcp"
	"github.com/aws-samples/sample-hipaa-assistant/internal/report"
	"github.com/aws-samples/sample-hipaa-assistant/internal/retrieval"
	"github.com/aws-samples/sample-hipaa-assistant/internal/scan"
)

const disclaimer = catalog.Disclaimer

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
  hipaa-assistant <command> [options] <file|dir>...

Commands:
  scan          Scan CloudFormation/Terraform for potential HIPAA issues (offline; JSON output)
  review-code   Review application code for HIPAA issues (uses Amazon Bedrock; JSON output)
  report        Render findings JSON (from scan or review-code) into an html/md/csv document
  mcp           Run the MCP server over stdio for Kiro or another MCP client such as Claude
  version       Print the version

Examples:
  hipaa-assistant scan infra/
  hipaa-assistant scan --out report.html infra/
  hipaa-assistant review-code --out code-report.html src/
  hipaa-assistant scan --fail-on-findings --format sarif infra/

Run 'hipaa-assistant <command> -h' for a command's options.

Guidance only. Not legal advice; does not guarantee HIPAA compliance.
`

const (
	scanUsage       = "hipaa-assistant scan [--format json|text|sarif] [--out report.html|md|csv] [--fail-on-findings] [--verbose] <file|dir>..."
	reviewCodeUsage = "hipaa-assistant review-code [--model M] [--region R] [--format json|text|sarif] [--out report.html|md|csv] [--verbose] [--fail-on-findings] <file|dir>..."
	reportUsage     = "hipaa-assistant report [--format html|md|csv] [--out file] [findings.json...]   (merges JSON from stdin or files)"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		return
	}
	switch os.Args[1] {
	case "help", "-h", "--help":
		fmt.Print(usage)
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
	case "review-code":
		os.Exit(runReviewCode(os.Args[2:]))
	case "report":
		os.Exit(runReport(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "hipaa-assistant: unknown command %q. Run 'hipaa-assistant --help' for usage.\n", os.Args[1])
		os.Exit(2)
	}
}

// helpRequested reports whether the args ask for a command's help, so help can
// be sent to stdout with a zero exit (per CLI convention) rather than treated
// as an error.
func helpRequested(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "-help" || a == "--help" {
			return true
		}
	}
	return false
}

// showHelp prints a subcommand's usage line and flag options to stdout.
func showHelp(fs *flag.FlagSet, usageLine string) {
	fs.SetOutput(os.Stdout)
	fmt.Printf("Usage: %s\n\nOptions:\n", usageLine)
	fs.PrintDefaults()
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
	format := flags.String("format", "json", "output format: json, text, or sarif")
	out := flags.String("out", "", "write an html, md, or csv report to this file (format from the extension)")
	if helpRequested(args) {
		showHelp(flags, scanUsage)
		return 0
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	paths := flags.Args()
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "Usage:", scanUsage)
		return 2
	}

	results, err := scan.Paths(paths)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}

	if *out != "" {
		if code := writeReportFile(results, *out); code != 0 {
			return code
		}
	} else if !emitResults(results, *format, *verbose) {
		return 2
	}
	if scanHasFindings(results) && *failOnFindings {
		return 1
	}
	return 0
}

// reportFormatFromExt maps a report file extension to its renderer format.
func reportFormatFromExt(path string) (string, bool) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".html", ".htm":
		return "html", true
	case ".md", ".markdown":
		return "md", true
	case ".csv":
		return "csv", true
	}
	return "", false
}

// renderReport renders findings as a shareable document in the given format.
// Shared by the --out path of scan/review-code and the report command.
func renderReport(items []report.Item, format string) (string, error) {
	switch format {
	case "html":
		return report.HTML(items)
	case "md", "markdown":
		return report.Markdown(items)
	case "csv":
		return report.CSV(items)
	}
	return "", fmt.Errorf("unknown report format %q (use html, md, or csv)", format)
}

// writeReportFile renders results into the report document implied by outPath's
// extension and writes it, returning a process exit code. Shared by scan and
// review-code so --out behaves identically for both.
func writeReportFile(results []scan.Result, outPath string) int {
	format, ok := reportFormatFromExt(outPath)
	if !ok {
		fmt.Fprintf(os.Stderr, "hipaa-assistant: unsupported --out extension %q; use .html, .md, or .csv\n", filepath.Ext(outPath))
		return 2
	}
	doc, err := renderReport(report.ItemsFrom(results), format)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}
	if err := os.WriteFile(outPath, []byte(doc), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}
	fmt.Fprintln(os.Stderr, "wrote", outPath)
	return 0
}

// emitResults renders scan results in the chosen format to stdout, returning
// false (after printing an error) for an unknown format. Shared by scan and
// review-code so their output is identical across both.
func emitResults(results []scan.Result, format string, verbose bool) bool {
	switch format {
	case "text", "":
		printScanText(results, verbose)
	case "json":
		out, err := scan.JSON(results)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
			return false
		}
		fmt.Println(out)
	case "sarif":
		out, err := scan.SARIF(results, buildVersion())
		if err != nil {
			fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
			return false
		}
		fmt.Println(out)
	default:
		fmt.Fprintf(os.Stderr, "hipaa-assistant: unknown format %q (use text, json, or sarif)\n", format)
		return false
	}
	return true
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

// printScanText renders the canonical scan.Paths results: a summary line,
// resource findings grouped by file, then the account-level findings (already
// deduplicated by scan.Paths) under one heading. Returns whether any findings
// were present.
func printScanText(results []scan.Result, verbose bool) bool {
	fmt.Println(disclaimer)

	var files []scan.Result
	var account []iac.Finding
	resourceCount := 0
	for _, r := range results {
		if r.Path == scan.AccountScope {
			account = r.Findings
			continue
		}
		files = append(files, r)
		resourceCount += len(r.Findings)
	}

	if resourceCount+len(account) == 0 {
		fmt.Println("\nNo potential HIPAA Security Rule issues found. This is not a guarantee of compliance.")
		fmt.Println("\n" + catalog.BAAReminder)
		return false
	}

	if len(account) > 0 {
		fmt.Printf("\n%d potential issue(s) across %d file(s): %d on resources, %d account-level.\n",
			resourceCount+len(account), len(files), resourceCount, len(account))
	} else {
		fmt.Printf("\n%d potential issue(s) across %d file(s).\n", resourceCount, len(files))
	}
	if !verbose {
		fmt.Println("Re-run with --verbose for full remediation and citation links, or with --out report.html for a shareable document.")
	}

	for _, g := range files {
		fmt.Printf("\n%s\n", g.Path)
		for _, f := range g.Findings {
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
			fmt.Printf("  [%s] %s: %s\n", f.Citation, label, f.Issue)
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

// runReviewCode reviews application source for HIPAA issues using Amazon Bedrock
// and returns a process exit code (0 ok/advisory, 1 findings with
// --fail-on-findings, 2 usage or operational error). Unlike scan/report, this
// needs AWS credentials and Bedrock model access.
func runReviewCode(args []string) int {
	flags := flag.NewFlagSet("review-code", flag.ContinueOnError)
	model := flags.String("model", code.DefaultModelID, "Bedrock model or inference profile ID")
	region := flags.String("region", code.DefaultRegion, "AWS Region for Bedrock")
	format := flags.String("format", "json", "output format: json, text, or sarif")
	out := flags.String("out", "", "write an html, md, or csv report to this file (format from the extension)")
	verbose := flags.Bool("verbose", false, "include the full issue, remediation, and verify link for each finding")
	failOnFindings := flags.Bool("fail-on-findings", false, "exit non-zero (1) when findings are present; for CI gates")
	if helpRequested(args) {
		showHelp(flags, reviewCodeUsage)
		return 0
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	paths := flags.Args()
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "Usage:", reviewCodeUsage)
		return 2
	}

	ctx := context.Background()
	analyzer, err := code.NewBedrockAnalyzer(ctx, *region, *model)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}
	findings, skipped, err := code.Review(ctx, paths, analyzer, reviewProgress())
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant: code review failed:", err)
		fmt.Fprintf(os.Stderr, "review-code calls Amazon Bedrock. Confirm AWS credentials for region %s, that access to model %s is enabled, and that the role allows bedrock:InvokeModel and bedrock:GetInferenceProfile.\n", *region, *model)
		return 2
	}
	for _, p := range skipped {
		fmt.Fprintf(os.Stderr, "hipaa-assistant: skipped %s (model response was not valid JSON findings)\n", p)
	}

	results := reviewResults(findings)
	if *out != "" {
		if code := writeReportFile(results, *out); code != 0 {
			return code
		}
	} else if !emitResults(results, *format, *verbose) {
		return 2
	}
	if len(findings) > 0 && *failOnFindings {
		return 1
	}
	return 0
}

// reviewProgress returns a per-file progress reporter that overwrites a single
// line on stderr, or nil when stderr is not a terminal (so piped/CI output
// stays clean). review-code can be slow — one Bedrock call per file.
func reviewProgress() func(done, total int, path string) {
	info, err := os.Stderr.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return nil
	}
	return func(done, total int, path string) {
		fmt.Fprintf(os.Stderr, "\r\033[KReviewing %d/%d: %s", done, total, path)
		if done == total {
			fmt.Fprintln(os.Stderr)
		}
	}
}

// reviewResults converts code-review findings into scan results (grouped by
// file) so review-code reuses the same output path as scan. The locator carries
// the line and the verbatim quote that grounds the finding.
func reviewResults(findings []code.Finding) []scan.Result {
	byFile := map[string][]iac.Finding{}
	var order []string
	for _, f := range findings {
		if _, seen := byFile[f.File]; !seen {
			order = append(order, f.File)
		}
		locator := fmt.Sprintf("line %d", f.Line)
		if q := truncate(f.Quote, 100); q != "" {
			locator += ": " + q
		}
		byFile[f.File] = append(byFile[f.File], iac.Finding{
			Resource:    locator,
			Citation:    f.Citation,
			Issue:       f.Issue,
			Remediation: f.Remediation,
		})
	}
	results := make([]scan.Result, 0, len(order))
	for _, file := range order {
		results = append(results, scan.Result{Path: file, Findings: byFile[file]})
	}
	return results
}

// truncate shortens a string to at most n runes, appending an ellipsis.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// runReport scans the given paths and writes a compliance report in the chosen
// format (html, md, or csv) to a file or stdout.
// runReport renders findings JSON (from scan or review-code) into a shareable
// document. It reads one or more findings-JSON files (merged in order) or, when
// none are given, piped stdin. It does not scan; analysis lives in scan and
// review-code, so the same JSON from either feeds the one renderer here.
func runReport(args []string) int {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	format := flags.String("format", "html", "report format: html, md, or csv")
	outPath := flags.String("out", "", "write the report to this file instead of stdout")
	if helpRequested(args) {
		showHelp(flags, reportUsage)
		return 0
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}

	results, ok := readFindings(flags.Args())
	if !ok {
		return 2
	}
	items := report.ItemsFrom(results)

	output, err := renderReport(items, *format)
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

// readFindings loads findings JSON from the given files (merged in order) or,
// when none are given, from piped stdin. It returns ok=false (after printing an
// error or usage to stderr) when there is no input or a source can't be read or
// parsed. Merging lets one report combine, for example, scan and review-code
// output.
func readFindings(files []string) ([]scan.Result, bool) {
	if len(files) > 0 {
		var results []scan.Result
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
				return nil, false
			}
			r, err := scan.ParseJSON(data)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hipaa-assistant: %s: not valid findings JSON (%v)\n", f, err)
				return nil, false
			}
			results = append(results, r...)
		}
		return results, true
	}

	// No files: read findings from piped stdin. A terminal (or no pipe) means
	// nothing was provided, so show usage rather than block on a read.
	if info, err := os.Stdin.Stat(); err != nil || info.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprintln(os.Stderr, "Usage:", reportUsage)
		return nil, false
	}
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return nil, false
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		fmt.Fprintln(os.Stderr, "Usage:", reportUsage)
		return nil, false
	}
	results, err := scan.ParseJSON(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant: stdin: not valid findings JSON:", err)
		return nil, false
	}
	return results, true
}
