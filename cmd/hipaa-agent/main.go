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
	"gitlab.aws.dev/lralic/hipaa-agent/internal/mcp"
	"gitlab.aws.dev/lralic/hipaa-agent/internal/retrieval"
)

const usage = `hipaa-agent - CFR-grounded HIPAA Security Rule guidance

Usage:
  hipaa-agent mcp     Run the MCP server over stdio (for Kiro, Amazon Q, Claude, Cline)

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
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}
