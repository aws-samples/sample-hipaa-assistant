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
  hipaa-assistant mcp                Run the MCP server over stdio for Kiro, Amazon Q, or another MCP client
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
		if err := server.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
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
	if err := flags.Parse(args); err != nil {
		return 2
	}
	paths := flags.Args()
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "usage: hipaa-assistant scan [--fail-on-findings] <file|dir>...")
		return 2
	}

	results, err := scan.Paths(paths)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hipaa-assistant:", err)
		return 2
	}

	fmt.Println(disclaimer)
	total := 0
	for _, result := range results {
		for _, f := range result.Findings {
			total++
			fmt.Printf("\n%s [%s] %s", result.Path, f.Citation, f.Resource)
			if f.Type != "" {
				fmt.Printf(" (%s)", f.Type)
			}
			fmt.Printf("\n  Issue: %s\n  Remediation: %s\n", f.Issue, f.Remediation)
			if control, ok := catalog.ByCitation(f.Citation); ok {
				fmt.Printf("  Verify: %s\n", cfr.SectionSourceURL(control.Section))
			}
		}
	}
	if total == 0 {
		fmt.Println("\nNo potential HIPAA Security Rule issues found. This is not a guarantee of compliance.")
	} else {
		fmt.Printf("\n%d potential HIPAA Security Rule issue(s) across %d file(s).\n", total, len(results))
	}
	fmt.Println("\n" + catalog.BAAReminder)
	if total > 0 && *failOnFindings {
		return 1
	}
	return 0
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
