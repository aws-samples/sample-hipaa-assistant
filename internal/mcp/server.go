// Package mcp serves the grounded core to AI assistants over the Model Context
// Protocol using the official Go SDK (github.com/modelcontextprotocol/go-sdk).
// It ships no model: the assistant reasons, and these tools supply
// deterministic, citation-exact grounding. Every tool result states that it is
// guidance, not legal advice, and carries the citation, version date, and
// source URL needed to verify it.
package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
	"github.com/aws-samples/sample-hipaa-assistant/internal/code"
	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
	"github.com/aws-samples/sample-hipaa-assistant/internal/report"
	"github.com/aws-samples/sample-hipaa-assistant/internal/retrieval"
	"github.com/aws-samples/sample-hipaa-assistant/internal/scan"
)

const (
	serverName = "hipaa-assistant"
	disclaimer = catalog.Disclaimer
)

// Version is reported in the MCP initialize handshake; the command sets it from
// the binary's build version.
var Version = "dev"

// Regulations supplies verbatim CFR section text. cfr.Client satisfies it;
// tests supply a fake so the server is exercised without a network call.
type Regulations interface {
	Section(ctx context.Context, section string) (*cfr.Section, error)
}

// Server holds the grounded-core dependencies and builds the MCP server.
type Server struct {
	regs      Regulations
	retriever retrieval.Retriever
}

// New returns a Server backed by the given regulation source and retriever.
func New(regs Regulations, retriever retrieval.Retriever) *Server {
	return &Server{regs: regs, retriever: retriever}
}

// codeFinding is an issue the assistant identified while reviewing source code,
// tagged with the control citation it maps to.
type codeFinding struct {
	Citation string `json:"citation" jsonschema:"Control citation: one of 164.312(e)(1), 164.312(a)(2)(iv), 164.312(a)(1), 164.312(b)."`
	File     string `json:"file,omitempty" jsonschema:"Path to the source file the quote is from, so the tool can read it and confirm the quote is real."`
	Quote    string `json:"quote,omitempty" jsonschema:"A short snippet copied verbatim from that file as evidence; the tool checks it appears in the file and marks the finding unverified if it cannot."`
	Location string `json:"location,omitempty" jsonschema:"Where in the code, for example file and line."`
	Detail   string `json:"detail,omitempty" jsonschema:"What you found and why it is a concern."`
}

// Tool argument types. Field descriptions feed the auto-generated input schema.
type (
	queryArgs struct {
		Query string `json:"query" jsonschema:"Plain-language question or topic, e.g. 'encrypt patient data at rest' or 'audit logging'."`
	}
	sectionArgs struct {
		Section string `json:"section" jsonschema:"CFR section number, e.g. '164.312'."`
	}
	contentArgs struct {
		Content string `json:"content" jsonschema:"The infrastructure-as-code to scan: CloudFormation JSON/YAML or Terraform HCL. For AWS CDK or SAM, pass synthesized templates (cdk.out/ or .aws-sam/), not the CDK/SAM source."`
	}
	reviewCodeArgs struct {
		Findings []codeFinding `json:"findings,omitempty" jsonschema:"Issues found while reviewing the code. Omit to first retrieve the concerns to check; otherwise tag each issue with its control citation."`
	}
)

// MCPServer builds the configured SDK server with all tools registered.
func (s *Server) MCPServer() *sdk.Server {
	srv := sdk.NewServer(&sdk.Implementation{Name: serverName, Version: Version}, nil)

	sdk.AddTool(srv, &sdk.Tool{Name: "find_controls",
		Description: "Find the HIPAA Security Rule controls relevant to a question, AWS service, or topic. Use this for any question about what HIPAA requires, which controls apply, or whether something is HIPAA-relevant; answer from the returned verbatim, cited CFR rather than from memory, since the regulation changes and this returns the current text. Returns matched controls with their AWS service mappings and the verbatim regulation."},
		s.findControls)
	sdk.AddTool(srv, &sdk.Tool{Name: "get_regulation",
		Description: "Get the current, verbatim text of a HIPAA Security Rule CFR section (for example 164.312) with its citation, published version date, and source URL. Use this to quote or confirm what a section actually says instead of recalling it; the text is fetched live from eCFR."},
		s.getRegulation)
	sdk.AddTool(srv, &sdk.Tool{Name: "review_infra",
		Description: "Review CloudFormation (JSON or YAML) or Terraform infrastructure-as-code for potential HIPAA Security Rule gaps. Use this for any question about whether infrastructure-as-code is HIPAA-compliant or what its gaps are. Input must be synthesized CloudFormation or Terraform, NOT higher-level source: for AWS CDK or AWS SAM, run `cdk synth` (or `sam build`) first and pass the generated templates from cdk.out/ (or .aws-sam/), rather than reading the CDK/SAM source. Reviewing the source by hand bypasses this deterministic, cited scanner. Returns advisory, cited findings with concrete remediation and the verbatim regulation. When you present the findings to the user, keep each finding's Verify link (the eCFR paragraph URL) so they can confirm it against the source. Not a guarantee of compliance."},
		s.scanIaC)
	sdk.AddTool(srv, &sdk.Tool{Name: "review_code",
		Description: "Review application source for HIPAA Security Rule issues. Use this before answering any question about whether code is HIPAA-compliant or what to check in code that may handle ePHI. Call with no arguments to get the cited concerns to check (disabled TLS verification, weak cryptography, hardcoded credentials, ePHI written to logs); you perform the analysis, then call again with findings (each tagged with a control citation, the file path, and a short quote copied verbatim from that file) to return them as structured, cited findings with verbatim CFR. The tool reads each file and confirms the quote appears in it, marking any it cannot find as unverified, so a finding cannot rest on a fabricated quote. When you present the findings to the user, keep each finding's Verify link (the eCFR paragraph URL) so they can confirm it against the source. Advisory; apply judgment about whether a code path actually handles ePHI; not a guarantee of compliance."},
		s.reviewCode)
	sdk.AddTool(srv, &sdk.Tool{Name: "generate_report",
		Description: "Generate a shareable HIPAA Security Rule findings report (Markdown) from CloudFormation or Terraform: a table of findings (citation, control, resource, issue, recommendation) with each citation linking to the eCFR paragraph, ready to hand to a compliance officer. For HTML, CSV, or SARIF output, use the CLI: 'hipaa-assistant report --format html|csv|sarif'."},
		s.generateReport)

	return srv
}

// Run serves the MCP server over stdio until the client disconnects. A client
// disconnect (EOF), a cancelled context, or the SDK's "server is closing"
// signal are all normal shutdowns, not errors.
func (s *Server) Run(ctx context.Context) error {
	err := s.MCPServer().Run(ctx, &sdk.StdioTransport{})
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) ||
		strings.Contains(err.Error(), "server is closing") {
		return nil
	}
	return err
}

func text(s string) *sdk.CallToolResult {
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: s}}}
}

func errText(s string) *sdk.CallToolResult {
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: s}}, IsError: true}
}

// sectionSet collects CFR section numbers in first-seen order, so a tool
// result's verbatim-regulation grounding lists each cited section exactly once.
type sectionSet struct {
	order []string
	seen  map[string]bool
}

func newSectionSet() *sectionSet { return &sectionSet{seen: map[string]bool{}} }

// add records a section, ignoring blanks and repeats.
func (ss *sectionSet) add(section string) {
	if section != "" && !ss.seen[section] {
		ss.seen[section] = true
		ss.order = append(ss.order, section)
	}
}

// addCitation records the section of the control a citation maps to, if any.
func (ss *sectionSet) addCitation(citation string) {
	if c, ok := catalog.ByCitation(citation); ok {
		ss.add(c.Section)
	}
}

// parseIaC validates and parses IaC content for a tool, returning either the
// findings or an error result to hand back to the caller (with emptyMsg used
// when no content was provided). Shared by review_infra and generate_report.
func (s *Server) parseIaC(content, emptyMsg string) ([]iac.Finding, *sdk.CallToolResult) {
	if strings.TrimSpace(content) == "" {
		return nil, errText(emptyMsg)
	}
	findings, err := iac.ScanIaC([]byte(content))
	if err != nil {
		return nil, errText("Could not parse the infrastructure-as-code (CloudFormation JSON/YAML or Terraform): " + err.Error())
	}
	return findings, nil
}

func (s *Server) getRegulation(ctx context.Context, _ *sdk.CallToolRequest, in sectionArgs) (*sdk.CallToolResult, any, error) {
	if strings.TrimSpace(in.Section) == "" {
		return errText("Provide a CFR section, e.g. 164.312."), nil, nil
	}
	sec, err := s.regs.Section(ctx, in.Section)
	if err != nil {
		return errText(fmt.Sprintf("Could not retrieve %s: %v", in.Section, err)), nil, nil
	}
	return text(formatSection(sec)), nil, nil
}

func (s *Server) findControls(ctx context.Context, _ *sdk.CallToolRequest, in queryArgs) (*sdk.CallToolResult, any, error) {
	if strings.TrimSpace(in.Query) == "" {
		return errText("Provide a question or topic, e.g. 'encrypt data at rest'."), nil, nil
	}
	results := s.retriever.Search(in.Query)
	if len(results) == 0 {
		return text(disclaimer + "\n\nNo matching HIPAA Security Rule controls found for: " + in.Query), nil, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nControls relevant to %q:\n", disclaimer, in.Query)
	sections := newSectionSet()
	for _, r := range results {
		c := r.Control
		sections.add(c.Section)
		fmt.Fprintf(&b, "\n[%s] %s (%s)\n  AWS: %s\n  Guidance: %s\n  Sources: %s\n",
			c.Citation, c.Label, c.Designation,
			strings.Join(c.AWSServices, ", "), c.Guidance, catalog.FormatSources(c.Sources))
	}
	s.appendGrounding(ctx, &b, sections.order)
	return text(b.String()), nil, nil
}

func (s *Server) scanIaC(ctx context.Context, _ *sdk.CallToolRequest, in contentArgs) (*sdk.CallToolResult, any, error) {
	findings, errResult := s.parseIaC(in.Content, "Provide infrastructure-as-code to scan (CloudFormation JSON/YAML or Terraform HCL).")
	if errResult != nil {
		return errResult, nil, nil
	}
	return text(s.findingsText(ctx, findings,
		"No potential HIPAA Security Rule issues found in the provided infrastructure-as-code. This is not a guarantee of compliance.")), nil, nil
}

func (s *Server) generateReport(ctx context.Context, _ *sdk.CallToolRequest, in contentArgs) (*sdk.CallToolResult, any, error) {
	findings, errResult := s.parseIaC(in.Content, "Provide infrastructure-as-code (CloudFormation or Terraform) to report on.")
	if errResult != nil {
		return errResult, nil, nil
	}
	items := report.ItemsFrom([]scan.Result{{Findings: findings}})
	markdown, err := report.Markdown(items)
	if err != nil {
		return errText("Could not build the report: " + err.Error()), nil, nil
	}
	return text(markdown), nil, nil
}

// reviewCode grounds the assistant's code review. With no findings it returns
// the cited checklist of concerns to look for; with findings it returns them as
// structured, cited output, validating each citation against a real control AND
// verifying each finding's quote appears verbatim in the named file. Findings
// whose quote cannot be confirmed are reported as unverified and kept out of the
// grounded set, so a finding cannot rest on a fabricated quote.
func (s *Server) reviewCode(ctx context.Context, _ *sdk.CallToolRequest, in reviewCodeArgs) (*sdk.CallToolResult, any, error) {
	var b strings.Builder
	sections := newSectionSet()

	if len(in.Findings) == 0 {
		fmt.Fprintf(&b, "%s\n\nReview the application source for these HIPAA Security Rule concerns, then call review_code "+
			"again with the issues you find. For each, give its control citation, the file path, and a short quote copied "+
			"verbatim from that file as evidence. The tool confirms each quote appears in the file and marks any it cannot "+
			"find as unverified:\n", disclaimer)
		for _, c := range code.Concerns() {
			fmt.Fprintf(&b, "\n[%s] %s\n  Look for: %s\n", c.Citation, c.Topic, c.LookFor)
			sections.addCitation(c.Citation)
		}
		s.appendGrounding(ctx, &b, sections.order)
		return text(b.String()), nil, nil
	}

	// Verify each finding's quote against the file it cites. Cache file reads so
	// several findings in one file cost one read; nil marks an unreadable path.
	fileCache := map[string][]byte{}
	readFile := func(path string) ([]byte, bool) {
		if path == "" {
			return nil, false
		}
		if data, seen := fileCache[path]; seen {
			return data, data != nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			fileCache[path] = nil
			return nil, false
		}
		fileCache[path] = data
		return data, true
	}

	var verified, unverified strings.Builder
	nVerified, nUnverified := 0, 0
	for _, f := range in.Findings {
		if _, ok := code.ConcernByCitation(f.Citation); !ok {
			nUnverified++
			fmt.Fprintf(&unverified, "\n[unrecognized: %s] %s\n  %s\n  Note: not a recognized application-code control. Use one of: %s.\n",
				f.Citation, f.Location, f.Detail, strings.Join(code.Citations(), ", "))
			continue
		}

		src, haveFile := readFile(f.File)
		quoteOK := haveFile && code.QuoteVerified(src, f.Quote)
		entry := &verified
		if !quoteOK {
			entry = &unverified
		}

		fmt.Fprintf(entry, "\n[%s] %s\n", f.Citation, f.Location)
		if d := strings.TrimSpace(f.Detail); d != "" {
			fmt.Fprintf(entry, "  Issue: %s\n", d)
		}
		if q := strings.TrimSpace(f.Quote); q != "" {
			fmt.Fprintf(entry, "  Quote: %s\n", q)
		}
		writeControlAndVerify(entry, f.Citation)
		if quoteOK {
			nVerified++
			sections.addCitation(f.Citation) // ground (show verbatim CFR) only for verified findings
		} else {
			nUnverified++
			switch {
			case f.File == "":
				fmt.Fprintln(entry, "  Unverified: no file given to confirm the quote.")
			case !haveFile:
				fmt.Fprintf(entry, "  Unverified: could not read %s.\n", f.File)
			case strings.TrimSpace(f.Quote) == "":
				fmt.Fprintf(entry, "  Unverified: no quote given to confirm against %s.\n", f.File)
			default:
				fmt.Fprintf(entry, "  Unverified: quote not found verbatim in %s.\n", f.File)
			}
		}
	}

	fmt.Fprintf(&b, "%s\n\nReviewed %d code finding(s): %d verified against the source, %d unverified.\n",
		disclaimer, len(in.Findings), nVerified, nUnverified)
	if nVerified > 0 {
		fmt.Fprintf(&b, "\nVerified (quote confirmed verbatim in the file):\n%s", verified.String())
	}
	if nUnverified > 0 {
		fmt.Fprintf(&b, "\nUnverified (re-read the file and quote the exact text, or drop the finding):\n%s", unverified.String())
	}
	s.appendGrounding(ctx, &b, sections.order)
	b.WriteString("\n" + catalog.BAAReminder + "\n")
	return text(b.String()), nil, nil
}

// writeControlAndVerify writes the two lines that end every finding the same way
// across review_infra and review_code: the control label and designation, then a
// Verify link to the exact eCFR paragraph. Shared so both tools align and carry
// the same finding-level citation link the CLI shows.
func writeControlAndVerify(b *strings.Builder, citation string) {
	if control, ok := catalog.ByCitation(citation); ok {
		fmt.Fprintf(b, "  Control: %s (%s)\n", control.Label, control.Designation)
	}
	if url := cfr.CitationSourceURL(citation); url != "" {
		fmt.Fprintf(b, "  Verify: %s\n", url)
	}
}

// findingsText formats IaC findings into a cited string: each finding with its
// control mapping, then the verbatim CFR for the cited sections, then the BAA
// reminder.
func (s *Server) findingsText(ctx context.Context, findings []iac.Finding, emptyMessage string) string {
	if len(findings) == 0 {
		return disclaimer + "\n\n" + emptyMessage + "\n\n" + catalog.BAAReminder
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%d potential HIPAA Security Rule issue(s):\n", disclaimer, len(findings))
	sections := newSectionSet()
	for _, f := range findings {
		subject := f.Resource
		if f.Resource == iac.TemplateScope {
			subject = "Account-level"
		} else if f.Type != "" {
			subject = f.Resource + " (" + f.Type + ")"
		}
		fmt.Fprintf(&b, "\n[%s] %s\n  Issue: %s\n", f.Citation, subject, f.Issue)
		if f.Remediation != "" {
			fmt.Fprintf(&b, "  Recommendation: %s\n", f.Remediation)
		}
		writeControlAndVerify(&b, f.Citation)
		if control, ok := catalog.ByCitation(f.Citation); ok {
			sections.add(control.Section)
		}
	}
	s.appendGrounding(ctx, &b, sections.order)
	b.WriteString("\n" + catalog.BAAReminder + "\n")
	return b.String()
}

// appendGrounding appends the verbatim CFR text for the given sections, in
// order, so every tool result carries its own citations and can be verified.
func (s *Server) appendGrounding(ctx context.Context, b *strings.Builder, sections []string) {
	b.WriteString("\nVerbatim regulation text:\n")
	for _, section := range sections {
		sec, err := s.regs.Section(ctx, section)
		if err != nil {
			fmt.Fprintf(b, "\n(could not retrieve %s: %v)\n", section, err)
			continue
		}
		b.WriteString("\n" + formatSection(sec))
	}
}

func formatSection(sec *cfr.Section) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%s\nCitation: %s | Version: %s | Source: %s\n\n%s\n",
		disclaimer, sec.Heading, sec.Citation, sec.VersionDate, sec.SourceURL,
		strings.Join(sec.Paragraphs, "\n\n"))
	return b.String()
}
