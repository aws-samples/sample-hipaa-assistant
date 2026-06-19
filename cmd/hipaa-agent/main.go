// Command hipaa-agent serves CFR-grounded HIPAA Security Rule guidance.
//
// It provides cited guidance, not legal advice, and does not guarantee HIPAA
// compliance.
package main

import (
	"context"
	"fmt"
	"os"
	"runtime/debug"

	"gitlab.aws.dev/lralic/hipaa-agent/internal/catalog"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/cfr"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/iac"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/mcp"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/retrieval"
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

const usage = `hipaa-agent - CFR-grounded HIPAA Security Rule guidance

Usage:
  hipaa-agent mcp                Run the MCP server over stdio (Kiro, Amazon Q, Claude, Cline)
  hipaa-agent scan <file>        Scan a CloudFormation (JSON/YAML) or Terraform file for potential HIPAA gaps
  hipaa-agent version            Print the version

Guidance only. Not legal advice; does not guarantee HIPAA compliance.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Println("hipaa-agent", buildVersion())
	case "mcp":
		server := mcp.New(cfr.NewClient(), retrieval.NewLexical(catalog.Controls()))
		if err := server.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hipaa-agent:", err)
			os.Exit(1)
		}
	case "scan":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: hipaa-agent scan <cloudformation.json>")
			os.Exit(2)
		}
		if err := scan(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "hipaa-agent:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

// scan reads an IaC file (CloudFormation JSON/YAML or Terraform) and prints
// advisory, cited findings. Findings are advisory, so a clean exit (0) is
// returned regardless.
func scan(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	findings, err := iac.ScanIaC(data)
	if err != nil {
		return err
	}
	fmt.Println(disclaimer)
	if len(findings) == 0 {
		fmt.Println("\nNo potential HIPAA Security Rule issues found. This is not a guarantee of compliance.")
		return nil
	}
	fmt.Printf("\n%d potential HIPAA Security Rule issue(s):\n", len(findings))
	for _, f := range findings {
		fmt.Printf("\n[%s] %s", f.Citation, f.Resource)
		if f.Type != "" {
			fmt.Printf(" (%s)", f.Type)
		}
		fmt.Printf("\n  Issue: %s\n  Remediation: %s\n", f.Issue, f.Remediation)
	}
	return nil
}
