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
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aws-samples/sample-hipaa-assistant/internal/arch"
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

// liveResource is a deployed resource the assistant gathered read-only (for
// example via the AWS MCP Server) and normalized to CloudFormation-style shape.
type liveResource struct {
	Type       string         `json:"type" jsonschema:"CloudFormation-style resource type, e.g. AWS::RDS::DBInstance."`
	Name       string         `json:"name,omitempty" jsonschema:"Resource name or identifier."`
	Properties map[string]any `json:"properties,omitempty" jsonschema:"Resource properties using CloudFormation property names, e.g. StorageEncrypted, PubliclyAccessible."`
}

// codeFinding is an issue the assistant identified while reviewing source code,
// tagged with the control citation it maps to.
type codeFinding struct {
	Citation string `json:"citation" jsonschema:"Control citation: one of 164.312(e)(1), 164.312(a)(2)(iv), 164.312(a)(1), 164.312(b)."`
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
		Content string `json:"content" jsonschema:"The infrastructure-as-code to scan (CloudFormation JSON/YAML or Terraform HCL)."`
	}
	componentsArgs struct {
		Components []string `json:"components" jsonschema:"AWS components and data flows identified in the diagram, e.g. [\"Amazon S3 (patient records)\", \"public Application Load Balancer\", \"Amazon RDS\"]."`
	}
	resourcesArgs struct {
		Resources []liveResource `json:"resources" jsonschema:"Deployed resources normalized to CloudFormation-style {type, name, properties}. Gather them read-only first (for example via the AWS MCP Server)."`
	}
	reviewCodeArgs struct {
		Findings []codeFinding `json:"findings,omitempty" jsonschema:"Issues found while reviewing the code. Omit to first retrieve the concerns to check; otherwise tag each issue with its control citation."`
	}
)

// MCPServer builds the configured SDK server with all tools registered.
func (s *Server) MCPServer() *sdk.Server {
	srv := sdk.NewServer(&sdk.Implementation{Name: serverName, Version: Version}, nil)

	sdk.AddTool(srv, &sdk.Tool{Name: "find_controls",
		Description: "Find the HIPAA Security Rule controls relevant to a question, AWS service, or topic. Use this for any question about what HIPAA requires, which controls apply, or whether something is HIPAA-relevant — answer from the returned verbatim, cited CFR rather than from memory, since the regulation changes and this returns the current text. Returns matched controls with their AWS service mappings and the verbatim regulation."},
		s.findControls)
	sdk.AddTool(srv, &sdk.Tool{Name: "get_regulation",
		Description: "Get the current, verbatim text of a HIPAA Security Rule CFR section (for example 164.312) with its citation, published version date, and source URL. Use this to quote or confirm what a section actually says instead of recalling it; the text is fetched live from eCFR."},
		s.getRegulation)
	sdk.AddTool(srv, &sdk.Tool{Name: "review_infra",
		Description: "Review CloudFormation (JSON or YAML) or Terraform infrastructure-as-code for potential HIPAA Security Rule gaps. Use this for any question about whether infrastructure-as-code is HIPAA-compliant or what its gaps are. Returns advisory, cited findings with concrete remediation and the verbatim regulation. Not a guarantee of compliance."},
		s.scanIaC)
	sdk.AddTool(srv, &sdk.Tool{Name: "review_code",
		Description: "Review application source for HIPAA Security Rule issues. Use this before answering any question about whether code is HIPAA-compliant or what to check in code that may handle ePHI. Call with no arguments to get the cited concerns to check (disabled TLS verification, weak cryptography, hardcoded credentials, ePHI written to logs); you perform the analysis, then call again with findings (each tagged with a control citation) to return them as structured, cited findings with verbatim CFR. Advisory; apply judgment about whether a code path actually handles ePHI; not a guarantee of compliance."},
		s.reviewCode)
	sdk.AddTool(srv, &sdk.Tool{Name: "review_architecture",
		Description: "Given the AWS components you identified in an architecture diagram, return the applicable HIPAA Security Rule controls and what to verify, cited to the verbatim regulation. Use this for any question about whether an architecture or design is HIPAA-compliant. The assistant extracts the components from the image first. A diagram shows topology, not configuration, so this is advisory: it says what to confirm, never that the architecture is compliant."},
		s.reviewArchitecture)
	sdk.AddTool(srv, &sdk.Tool{Name: "review_posture",
		Description: "Review the live posture of already-deployed AWS resources against the HIPAA Security Rule. Use this for any question about whether deployed or existing resources meet HIPAA. Gather the resources READ-ONLY first (for example via the AWS MCP Server) and pass each as {type, name, properties} using CloudFormation-style types and property names. Returns advisory, cited findings with remediation and verbatim CFR. Not a guarantee of compliance."},
		s.reviewPosture)
	sdk.AddTool(srv, &sdk.Tool{Name: "generate_report",
		Description: "Generate a shareable HIPAA Security Rule findings report (Markdown) from CloudFormation or Terraform: a table of findings (citation, control, resource, issue, recommendation) with each citation linking to the eCFR paragraph, ready to hand to a compliance officer. For HTML or CSV output, use the CLI: 'hipaa-assistant report --format html|csv'."},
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

func (s *Server) reviewPosture(ctx context.Context, _ *sdk.CallToolRequest, in resourcesArgs) (*sdk.CallToolResult, any, error) {
	if len(in.Resources) == 0 {
		return errText("Provide the deployed resources to review, each as {type, name, properties}. " +
			"Gather them read-only first (for example via the AWS MCP Server)."), nil, nil
	}
	normalized := make([]iac.Resource, 0, len(in.Resources))
	for _, r := range in.Resources {
		normalized = append(normalized, iac.Resource{Name: r.Name, Type: r.Type, Properties: r.Properties})
	}
	findings := iac.ScanCloudFormation(normalized)
	return text(s.findingsText(ctx, findings,
		"No potential HIPAA Security Rule issues found in the provided resources. This is not a guarantee of compliance.")), nil, nil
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

func (s *Server) reviewArchitecture(ctx context.Context, _ *sdk.CallToolRequest, in componentsArgs) (*sdk.CallToolResult, any, error) {
	if len(in.Components) == 0 {
		return errText("Provide the components identified in the architecture, for example " +
			"[\"Amazon S3 (patient records)\", \"public Application Load Balancer\", \"Amazon RDS\"]."), nil, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nHIPAA Security Rule controls that apply to this architecture (advisory; confirm in your environment):\n", disclaimer)
	sections := newSectionSet()
	for _, n := range arch.Review(in.Components) {
		fmt.Fprintf(&b, "\n[%s] %s", n.Citation, n.Reason)
		if control, ok := catalog.ByCitation(n.Citation); ok {
			fmt.Fprintf(&b, "\n  Control: %s (%s)\n  Sources: %s\n",
				control.Label, control.Designation, catalog.FormatSources(control.Sources))
			sections.add(control.Section)
		} else {
			b.WriteString("\n")
		}
	}
	s.appendGrounding(ctx, &b, sections.order)
	return text(b.String()), nil, nil
}

// reviewCode grounds the assistant's code review. With no findings it returns
// the cited checklist of concerns to look for; with findings it returns them as
// structured, cited output, validating each citation against a real control.
func (s *Server) reviewCode(ctx context.Context, _ *sdk.CallToolRequest, in reviewCodeArgs) (*sdk.CallToolResult, any, error) {
	var b strings.Builder
	sections := newSectionSet()

	if len(in.Findings) == 0 {
		fmt.Fprintf(&b, "%s\n\nReview the application source for these HIPAA Security Rule concerns, then call review_code "+
			"again with the issues you find (each tagged with its control citation) to ground them:\n", disclaimer)
		for _, c := range code.Concerns() {
			fmt.Fprintf(&b, "\n[%s] %s\n  Look for: %s\n", c.Citation, c.Topic, c.LookFor)
			sections.addCitation(c.Citation)
		}
		s.appendGrounding(ctx, &b, sections.order)
		return text(b.String()), nil, nil
	}

	fmt.Fprintf(&b, "%s\n\n%d code finding(s), grounded to the HIPAA Security Rule:\n", disclaimer, len(in.Findings))
	for _, f := range in.Findings {
		concern, ok := code.ConcernByCitation(f.Citation)
		if !ok {
			fmt.Fprintf(&b, "\n[unrecognized: %s] %s\n  %s\n  Note: not a recognized application-code control. Use one of: %s.\n",
				f.Citation, f.Location, f.Detail, strings.Join(code.Citations(), ", "))
			continue
		}
		fmt.Fprintf(&b, "\n[%s] %s", f.Citation, f.Location)
		if control, ok := catalog.ByCitation(f.Citation); ok {
			fmt.Fprintf(&b, "\n  Concern: %s\n  Control: %s (%s)\n", concern.Topic, control.Label, control.Designation)
		}
		if strings.TrimSpace(f.Detail) != "" {
			fmt.Fprintf(&b, "  Detail: %s\n", f.Detail)
		}
		sections.addCitation(f.Citation)
	}
	s.appendGrounding(ctx, &b, sections.order)
	return text(b.String()), nil, nil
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
		fmt.Fprintf(&b, "\n[%s] %s", f.Citation, f.Resource)
		if f.Type != "" {
			fmt.Fprintf(&b, " (%s)", f.Type)
		}
		fmt.Fprintf(&b, "\n  Issue: %s\n  Recommendation: %s\n", f.Issue, f.Remediation)
		if control, ok := catalog.ByCitation(f.Citation); ok {
			fmt.Fprintf(&b, "  Control: %s (%s)\n  AWS: %s\n  Sources: %s\n",
				control.Label, control.Designation, strings.Join(control.AWSServices, ", "),
				catalog.FormatSources(control.Sources))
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
