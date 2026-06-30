// Command hipaa-assistant serves CFR-grounded HIPAA Security Rule guidance.
//
// It provides cited guidance, not legal advice, and does not guarantee HIPAA
// compliance.
package main

import (
	"context"
	"encoding/json"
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
  review-infra  Review CloudFormation/Terraform for potential HIPAA issues (offline; current dir by default)
  review-code   Review application code for HIPAA issues (uses Amazon Bedrock; current dir by default)
  report        Render findings JSON (from review-infra or review-code) into an html/md/csv document
  install-mcp   Write the MCP client config (Kiro or Claude) so your assistant can use these tools
  mcp           Run the MCP server over stdio for Kiro or another MCP client such as Claude
  version       Print the version

Examples:
  hipaa-assistant review-infra                 review CloudFormation/Terraform in the current directory
  hipaa-assistant review-infra path/to/infra   review a specific file or directory
  hipaa-assistant review-infra <path> --out report.html
  hipaa-assistant review-code <path> --out code-report.html
  hipaa-assistant review-infra <path> --fail-on-findings

Run 'hipaa-assistant <command> -h' for a command's options.

Guidance only. Not legal advice; does not guarantee HIPAA compliance.
`

const (
	reviewInfraUsage = "hipaa-assistant review-infra [--json] [--out report.html|md|csv|sarif] [--fail-on-findings] [<file|dir>...]   (default: current directory)"
	reviewCodeUsage  = "hipaa-assistant review-code [--model M] [--region R] [--json] [--out report.html|md|csv|sarif] [--fail-on-findings] [<file|dir>...]   (default: current directory)"
	reportUsage      = "hipaa-assistant report [--format html|md|csv|sarif] [--out file] [findings.json...]   (merges JSON from stdin or files)"
	installMCPUsage  = "hipaa-assistant install-mcp [--kiro] [--claude]   (writes the MCP client config; prints it if no target given)"
)

const outFlagHelp = "write an html, md, csv, or sarif report to this file (format from the extension)"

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
	case "review-infra":
		os.Exit(runReviewInfra(os.Args[2:]))
	case "review-code":
		os.Exit(runReviewCode(os.Args[2:]))
	case "report":
		os.Exit(runReport(os.Args[2:]))
	case "install-mcp":
		os.Exit(runInstallMCP(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "hipaa-assistant: unknown command %q. Run 'hipaa-assistant --help' for usage.\n", os.Args[1])
		os.Exit(2)
	}
}

// fail prints a tool error to stderr (with the program prefix) and returns the
// operational exit code (2). It collapses the print-then-return-2 pattern that
// every operational error in the CLI shares.
func fail(err error) int {
	fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
	return 2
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

// runReviewInfra reviews the given CloudFormation/Terraform files or directories
// and returns a process exit code: 0 = no issues (or advisory mode), 1 = issues
// found with --fail-on-findings, 2 = usage or operational error.
// parseFlags parses fs but, unlike flag.FlagSet.Parse, allows flags to appear
// before, after, or interspersed with positional arguments, returning the
// positionals in order. Go's flag package stops at the first positional, so
// "review-infra <path> --out x" would otherwise treat --out as a positional.
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var positionals []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positionals, nil
		}
		positionals = append(positionals, rest[0])
		args = rest[1:]
	}
}

func runReviewInfra(args []string) int {
	flags := flag.NewFlagSet("review-infra", flag.ContinueOnError)
	failOnFindings := flags.Bool("fail-on-findings", false,
		"exit non-zero (1) when potential issues are found; for CI and pre-commit gates")
	jsonOut := flags.Bool("json", false, "print findings as JSON instead of the readable summary (for piping or CI)")
	out := flags.String("out", "", outFlagHelp)
	if helpRequested(args) {
		showHelp(flags, reviewInfraUsage)
		return 0
	}
	paths, err := parseFlags(flags, args)
	if err != nil {
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."} // zero-config: review the current directory
	}

	results, reviewed, err := scan.Paths(paths)
	if err != nil {
		return fail(err)
	}
	scope := reviewScope{
		reviewed: reviewed,
		noun:     "CloudFormation or Terraform",
		paths:    paths,
		hint:     "Point it at a template or directory, for example: hipaa-assistant review-infra path/to/your/infra",
	}
	return emitAndGate(results, scope, *out, *jsonOut, *failOnFindings)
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
	case ".sarif":
		return "sarif", true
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
	case "sarif":
		return report.SARIF(items)
	}
	return "", fmt.Errorf("unknown report format %q (use html, md, csv, or sarif)", format)
}

// writeDocument renders items as the report format implied by outPath's
// extension and writes the file, returning a process exit code. Shared by the
// --out path of review-infra/review-code and by the report command.
func writeDocument(items []report.Item, outPath string) int {
	format, ok := reportFormatFromExt(outPath)
	if !ok {
		fmt.Fprintf(os.Stderr, "hipaa-assistant: unsupported --out extension %q; use .html, .md, .csv, or .sarif\n", filepath.Ext(outPath))
		return 2
	}
	doc, err := renderReport(items, format)
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(outPath, []byte(doc), 0o644); err != nil {
		return fail(err)
	}
	fmt.Fprintln(os.Stderr, "wrote", outPath)
	return 0
}

// emitFindings renders findings to stdout — a readable human summary by default,
// or JSON with --json — or writes a report document to outPath when set (--out
// takes precedence). Returns a process exit code.
func emitFindings(results []scan.Result, scope reviewScope, outPath string, jsonOut bool) int {
	switch {
	case outPath != "":
		return writeDocument(report.ItemsFrom(results), outPath)
	case jsonOut:
		out, err := scan.JSON(results)
		if err != nil {
			return fail(err)
		}
		fmt.Println(out)
	default:
		printHuman(os.Stdout, results, scope)
	}
	return 0
}

// scanHasFindings reports whether any result produced a finding.
func scanHasFindings(results []scan.Result) bool {
	for _, r := range results {
		if len(r.Findings) > 0 {
			return true
		}
	}
	return false
}

// emitAndGate renders findings (per emitFindings) and then applies
// --fail-on-findings, returning the process exit code. Shared by review-infra
// and review-code.
func emitAndGate(results []scan.Result, scope reviewScope, outPath string, jsonOut, failOnFindings bool) int {
	if code := emitFindings(results, scope, outPath, jsonOut); code != 0 {
		return code
	}
	if failOnFindings && scanHasFindings(results) {
		return 1
	}
	return 0
}

// reviewScope describes what a review command looked at, so the human summary
// can report it and, when nothing was found, tell "no template/source was
// present" apart from "what was reviewed was clean".
type reviewScope struct {
	reviewed int      // number of files actually reviewed
	noun     string   // what was reviewed, e.g. "CloudFormation or Terraform"
	paths    []string // the paths the user asked to review
	hint     string   // a one-line next step shown when nothing was reviewed
}

// useColor reports whether to style terminal output. It is computed once from
// stdout: enabled only when stdout is a terminal and neither NO_COLOR (see
// no-color.org) nor a dumb terminal opts out. In pipes, CI, and tests stdout is
// not a terminal, so output stays plain and assertion-friendly.
var useColor = func() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	info, err := os.Stdout.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}()

// dim and bold wrap a whole string in an ANSI style when color is enabled, and
// return it unchanged otherwise. They wrap the entire string (never a fragment),
// so callers can still match on the inner text.
func dim(s string) string {
	if !useColor {
		return s
	}
	return "\033[2m" + s + "\033[0m"
}

func bold(s string) string {
	if !useColor {
		return s
	}
	return "\033[1m" + s + "\033[0m"
}

// plural renders "1 file" / "2 files" so count lines read naturally.
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// joinPaths renders the reviewed paths for the "nothing found" message, mapping
// the default "." to "the current directory" so the line reads clearly.
func joinPaths(paths []string) string {
	if len(paths) == 0 || (len(paths) == 1 && paths[0] == ".") {
		return "the current directory"
	}
	return strings.Join(paths, ", ")
}

// printHuman writes a readable, action-first summary: a line stating how much
// was reviewed and how many potential issues turned up, findings grouped by file
// (then account-level), and the BAA reminder. When nothing turned up it makes
// clear whether anything was reviewed at all, so an empty directory never looks
// like a clean pass. Regulation wording is never paraphrased here — each finding
// carries its citation and a link to the verbatim eCFR paragraph.
func printHuman(w io.Writer, results []scan.Result, scope reviewScope) {
	fmt.Fprintln(w, dim(catalog.Disclaimer))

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
	total := resourceCount + len(account)

	if total == 0 {
		if scope.reviewed == 0 {
			fmt.Fprintf(w, "\nReviewed 0 files: no %s files found in %s.\n", scope.noun, joinPaths(scope.paths))
			if scope.hint != "" {
				fmt.Fprintln(w, scope.hint)
			}
		} else {
			fmt.Fprintf(w, "\nReviewed %s; no potential HIPAA Security Rule issues found. This is not a guarantee of compliance.\n",
				plural(scope.reviewed, "file"))
		}
		fmt.Fprintln(w, "\n"+dim(catalog.BAAReminder))
		return
	}

	fmt.Fprintf(w, "\n%s\n", bold(fmt.Sprintf("Reviewed %s; %s to review.", plural(scope.reviewed, "file"), plural(total, "potential issue"))))
	fmt.Fprintln(w, "Advisory and cited to the eCFR; this is not a compliance determination.")
	sep := dim("  " + strings.Repeat("\u2500", 60))
	n := 0 // running finding number across all groups, so it matches the total above
	for _, g := range files {
		fmt.Fprintf(w, "\n%s\n", bold(g.Path))
		for i, f := range g.Findings {
			if i > 0 {
				fmt.Fprintln(w, sep)
			}
			n++
			printFindingHuman(w, n, f)
		}
	}
	if len(account) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("Account-level"))
		for i, f := range account {
			if i > 0 {
				fmt.Fprintln(w, sep)
			}
			n++
			printFindingHuman(w, n, f)
		}
	}
	fmt.Fprintln(w, "\n"+dim(catalog.BAAReminder))
}

// printFindingHuman writes one numbered finding action-first: the index and the
// resource and the gap, the remediation, then the control citation with a link
// to the verbatim eCFR paragraph (the authority; this tool never paraphrases the
// regulation). Continuation lines are indented to align under the resource, past
// the "[n] " prefix.
func printFindingHuman(w io.Writer, n int, f iac.Finding) {
	label := f.Resource
	if f.Resource == iac.TemplateScope {
		label = ""
	} else if f.Type != "" {
		label = f.Resource + " (" + f.Type + ")"
	}
	num := bold(fmt.Sprintf("[%d]", n))
	if label == "" {
		fmt.Fprintf(w, "  %s %s\n", num, f.Issue)
	} else {
		fmt.Fprintf(w, "  %s %s: %s\n", num, label, f.Issue)
	}
	if f.Remediation != "" {
		fmt.Fprintf(w, "      Recommendation: %s\n", f.Remediation)
	}
	fmt.Fprintf(w, "      HIPAA Security Rule %s", f.Citation)
	if c, ok := catalog.ByCitation(f.Citation); ok {
		fmt.Fprintf(w, " (%s)", c.Label)
	}
	if url := cfr.CitationSourceURL(f.Citation); url != "" {
		fmt.Fprintf(w, ". Verify: %s", url)
	}
	fmt.Fprintln(w)
}

// runReviewCode reviews application source for HIPAA issues using Amazon Bedrock
// and returns a process exit code (0 ok/advisory, 1 findings with
// --fail-on-findings, 2 usage or operational error). Unlike scan/report, this
// needs AWS credentials and Bedrock model access.
func runReviewCode(args []string) int {
	flags := flag.NewFlagSet("review-code", flag.ContinueOnError)
	model := flags.String("model", code.DefaultModelID, "Bedrock model or inference profile ID")
	region := flags.String("region", code.DefaultRegion, "AWS Region for Bedrock")
	out := flags.String("out", "", outFlagHelp)
	jsonOut := flags.Bool("json", false, "print findings as JSON instead of the readable summary (for piping or CI)")
	failOnFindings := flags.Bool("fail-on-findings", false, "exit non-zero (1) when findings are present; for CI gates")
	if helpRequested(args) {
		showHelp(flags, reviewCodeUsage)
		return 0
	}
	paths, err := parseFlags(flags, args)
	if err != nil {
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."} // zero-config: review source under the current directory
	}

	ctx := context.Background()
	analyzer, err := code.NewBedrockAnalyzer(ctx, *region, *model)
	if err != nil {
		return fail(err)
	}
	findings, reviewed, skipped, err := code.Review(ctx, paths, analyzer, reviewProgress())
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant: code review failed:", err)
		fmt.Fprintf(os.Stderr, "review-code calls Amazon Bedrock. Confirm AWS credentials for region %s, that access to model %s is enabled, and that the role allows bedrock:InvokeModel and bedrock:GetInferenceProfile.\n", *region, *model)
		return 2
	}
	for _, p := range skipped {
		fmt.Fprintf(os.Stderr, "hipaa-assistant: skipped %s (model response was not valid JSON findings)\n", p)
	}

	results := reviewResults(findings)
	scope := reviewScope{
		reviewed: reviewed,
		noun:     "source",
		paths:    paths,
		hint:     "Point it at your application source, for example: hipaa-assistant review-code .",
	}
	return emitAndGate(results, scope, *out, *jsonOut, *failOnFindings)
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
	b := scan.NewResultBuilder()
	for _, f := range findings {
		locator := fmt.Sprintf("line %d", f.Line)
		if q := truncate(f.Quote, 100); q != "" {
			locator += ": " + q
		}
		b.Add(f.File, iac.Finding{
			Resource:    locator,
			Citation:    f.Citation,
			Issue:       f.Issue,
			Remediation: f.Remediation,
		})
	}
	return b.Results()
}

// truncate shortens a string to at most n runes, appending an ellipsis.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// runInstallMCP writes (or prints) the MCP client config so an assistant can use
// these tools. It points the server at this binary's own absolute path, so the
// config keeps working regardless of how the binary was installed.
func runInstallMCP(args []string) int {
	flags := flag.NewFlagSet("install-mcp", flag.ContinueOnError)
	kiro := flags.Bool("kiro", false, "write the Kiro config (~/.kiro/settings/mcp.json)")
	claude := flags.Bool("claude", false, "write the Claude Code config (.mcp.json in the current directory)")
	if helpRequested(args) {
		showHelp(flags, installMCPUsage)
		return 0
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}

	exe, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	server := map[string]any{"command": exe, "args": []string{"mcp"}}

	if !*kiro && !*claude {
		blob, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"hipaa-assistant": server}}, "", "  ")
		fmt.Println("Add this to your MCP client config (command is this binary's absolute path):")
		fmt.Println()
		fmt.Println(string(blob))
		fmt.Println("\nOr write it automatically:")
		fmt.Println("  hipaa-assistant install-mcp --kiro     # ~/.kiro/settings/mcp.json")
		fmt.Println("  hipaa-assistant install-mcp --claude   # ./.mcp.json (Claude Code, current project)")
		return 0
	}

	code := 0
	if *kiro {
		home, err := os.UserHomeDir()
		if err != nil {
			return fail(err)
		}
		if c := writeMCPConfig(filepath.Join(home, ".kiro", "settings", "mcp.json"), server); c != 0 {
			code = c
		}
	}
	if *claude {
		if c := writeMCPConfig(".mcp.json", server); c != 0 {
			code = c
		}
	}
	return code
}

// writeMCPConfig merges a hipaa-assistant server entry into the mcpServers map
// of the given JSON config file, preserving any other servers and creating the
// file (and parent directories) when absent.
func writeMCPConfig(path string, server map[string]any) int {
	config := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &config); err != nil {
			fmt.Fprintf(os.Stderr, "hipaa-assistant: %s exists but is not valid JSON: %v\n", path, err)
			return 2
		}
	} else if !os.IsNotExist(err) {
		return fail(err)
	}

	servers, ok := config["mcpServers"].(map[string]any)
	if !ok {
		servers = map[string]any{}
		config["mcpServers"] = servers
	}
	servers["hipaa-assistant"] = server

	// A directory needs its owner traverse (execute) bit, so a <=0600 mode is
	// unusable; 0700 keeps the config dir owner-only.
	// nosemgrep: incorrect-default-permission
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fail(err)
	}
	out, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s; reload your assistant to pick up the hipaa-assistant tools\n", path)
	return 0
}

// runReport renders findings JSON (from review-infra or review-code) into a
// shareable document. It reads one or more findings-JSON files (merged in
// order) or, when none are given, piped stdin. It does not analyze; analysis
// lives in review-infra and review-code, so the same JSON from either feeds the
// one renderer here.
func runReport(args []string) int {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	format := flags.String("format", "html", "stdout report format when --out is not used: html, md, csv, or sarif")
	outPath := flags.String("out", "", outFlagHelp)
	if helpRequested(args) {
		showHelp(flags, reportUsage)
		return 0
	}
	paths, err := parseFlags(flags, args)
	if err != nil {
		return 2
	}

	results, ok := readFindings(paths)
	if !ok {
		return 2
	}
	items := report.ItemsFrom(results)

	// --out writes a file, format from its extension (consistent with
	// review-infra/review-code); without --out, render to stdout in --format.
	if *outPath != "" {
		return writeDocument(items, *outPath)
	}
	output, err := renderReport(items, *format)
	if err != nil {
		return fail(err)
	}
	fmt.Print(output)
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
