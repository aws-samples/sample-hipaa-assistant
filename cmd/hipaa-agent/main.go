// Command hipaa-agent serves CFR-grounded HIPAA Security Rule guidance.
//
// It provides cited guidance, not legal advice, and does not guarantee HIPAA
// compliance.
package main

import (
	"context"
	"fmt"
	"os"

	"gitlab.aws.dev/lralic/hipaa-agent/internal/catalog"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/cfr"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/iac"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/mcp"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/retrieval"
)

const disclaimer = "Guidance only. Not legal advice; does not guarantee HIPAA compliance."

const usage = `hipaa-agent - CFR-grounded HIPAA Security Rule guidance

Usage:
  hipaa-agent mcp                Run the MCP server over stdio (Kiro, Amazon Q, Claude, Cline)
  hipaa-agent scan <file>        Scan a CloudFormation (JSON or YAML) template for potential HIPAA gaps

Guidance only. Not legal advice; does not guarantee HIPAA compliance.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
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

// scan reads a CloudFormation JSON template and prints advisory, cited findings.
// Findings are advisory, so a clean exit (0) is returned regardless.
func scan(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	resources, err := iac.ParseCloudFormation(data)
	if err != nil {
		return err
	}
	findings := iac.Scan(resources)
	fmt.Println(disclaimer)
	if len(findings) == 0 {
		fmt.Println("\nNo potential HIPAA Security Rule gaps found. This is not a guarantee of compliance.")
		return nil
	}
	fmt.Printf("\n%d potential HIPAA Security Rule gap(s):\n", len(findings))
	for _, f := range findings {
		fmt.Printf("\n[%s] %s", f.Citation, f.Resource)
		if f.Type != "" {
			fmt.Printf(" (%s)", f.Type)
		}
		fmt.Printf("\n  Issue: %s\n  Remediation: %s\n", f.Issue, f.Remediation)
	}
	return nil
}
