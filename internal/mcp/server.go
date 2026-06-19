// Package mcp serves the grounded core to AI assistants over the Model Context
// Protocol (stdio, JSON-RPC 2.0). It ships no model: the assistant reasons, and
// these tools supply deterministic, citation-exact grounding. Every tool result
// states that it is guidance, not legal advice, and carries the citation,
// version date, and source URL needed to verify it.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/aws-samples/sample-hipaa-assistant/internal/arch"
	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
	"github.com/aws-samples/sample-hipaa-assistant/internal/code"
	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
	"github.com/aws-samples/sample-hipaa-assistant/internal/report"
	"github.com/aws-samples/sample-hipaa-assistant/internal/retrieval"
)

const (
	serverName            = "hipaa-assistant"
	defaultProtocol       = "2024-11-05"
	disclaimer            = "Guidance only. This is not legal advice and does not guarantee HIPAA compliance."
	maxLineBytes          = 1 << 20
	errMethodNotFound int = -32601
	errInvalidParams  int = -32602
)

// Version is the server version reported in the MCP initialize handshake. The
// command sets it from the binary's build version so serverInfo matches the
// released binary; it defaults to "dev" for tests and unversioned builds.
var Version = "dev"

// Regulations supplies verbatim CFR section text. cfr.Client satisfies it;
// tests supply a fake so the server is exercised without a network call.
type Regulations interface {
	Section(ctx context.Context, section string) (*cfr.Section, error)
}

// Server answers MCP requests over a reader/writer pair.
type Server struct {
	regulations Regulations
	retriever   retrieval.Retriever
}

func New(regulations Regulations, retriever retrieval.Retriever) *Server {
	return &Server{regulations: regulations, retriever: retriever}
}

type rpcRequest struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// liveResource is a deployed resource the assistant gathered read-only (for
// example via the AWS MCP Server) and normalized to CloudFormation-style shape.
type liveResource struct {
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties"`
}

// codeFinding is an issue the assistant identified while reviewing source code,
// tagged with the control citation it maps to. review_code grounds these; the
// assistant does the analysis.
type codeFinding struct {
	Citation string `json:"citation"`
	Location string `json:"location"`
	Detail   string `json:"detail"`
}

// Serve reads newline-delimited JSON-RPC messages until the input closes.
// Notifications (requests without an id) produce no response.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 4096), maxLineBytes)
	encoder := json.NewEncoder(out)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		result, rpcErr := s.dispatch(ctx, req)
		if len(req.ID) == 0 {
			continue
		}
		if err := encoder.Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		return s.initialize(req.Params), nil
	case "tools/list":
		return map[string]any{"tools": toolDefinitions()}, nil
	case "tools/call":
		return s.callTool(ctx, req.Params)
	case "ping":
		return map[string]any{}, nil
	default:
		return nil, &rpcError{Code: errMethodNotFound, Message: "method not found: " + req.Method}
	}
}

func (s *Server) initialize(params json.RawMessage) any {
	protocol := defaultProtocol
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(params, &p) == nil && p.ProtocolVersion != "" {
		protocol = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": protocol,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": serverName, "version": Version},
	}
}

func toolDefinitions() []map[string]any {
	stringArg := func(desc string) map[string]any {
		return map[string]any{"type": "string", "description": desc}
	}
	schema := func(prop string, arg map[string]any) map[string]any {
		return map[string]any{
			"type":       "object",
			"properties": map[string]any{prop: arg},
			"required":   []string{prop},
		}
	}
	return []map[string]any{
		{
			"name":        "find_controls",
			"description": "Find HIPAA Security Rule controls relevant to a question or AWS topic. Returns matched controls with their AWS service mappings and the verbatim, cited regulation text.",
			"inputSchema": schema("query", stringArg("Plain-language question or topic, e.g. 'encrypt patient data at rest' or 'audit logging'.")),
		},
		{
			"name":        "get_regulation",
			"description": "Get the verbatim text of a HIPAA CFR section with its citation, published version date, and source URL.",
			"inputSchema": schema("section", stringArg("CFR section number, e.g. '164.312'.")),
		},
		{
			"name":        "scan_iac",
			"description": "Scan CloudFormation (JSON or YAML) or Terraform infrastructure-as-code for potential HIPAA Security Rule gaps. Returns advisory, cited findings with concrete remediation and the verbatim regulation text. Not a guarantee of compliance.",
			"inputSchema": schema("content", stringArg("The infrastructure-as-code document to scan (CloudFormation JSON/YAML or Terraform HCL).")),
		},
		{
			"name":        "review_code",
			"description": "Review application source for HIPAA Security Rule issues. Call with no arguments to get the cited concerns to check (disabled TLS verification, weak cryptography, hardcoded credentials, ePHI written to logs). You perform the analysis, then call again with `findings` — each {citation, location, detail} tagged with one of the listed control citations — to get them returned as structured, cited findings with verbatim CFR. Advisory; apply judgment about whether a code path actually handles ePHI; not a guarantee of compliance.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"findings": map[string]any{
						"type":        "array",
						"description": "The issues you found while reviewing the code. Omit to first retrieve the concerns to check. Each item tags the issue with the control it maps to.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"citation": stringArg("Control citation: one of 164.312(e)(1), 164.312(a)(2)(iv), 164.312(a)(1), 164.312(b)."),
								"location": stringArg("Where in the code, for example file and line."),
								"detail":   stringArg("What you found and why it is a concern."),
							},
							"required": []string{"citation"},
						},
					},
				},
			},
		},
		{
			"name":        "review_architecture",
			"description": "Given the AWS components you identified in an architecture diagram, return the applicable HIPAA Security Rule controls and what to verify, cited to the verbatim regulation. The assistant should extract the components from the image first. A diagram shows topology, not configuration, so this is advisory: it says what to confirm, never that the architecture is compliant.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"components": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "The AWS components and data flows identified in the diagram, e.g. [\"Amazon S3 (patient records)\", \"public Application Load Balancer\", \"Amazon RDS\", \"CloudWatch Logs\"].",
					},
				},
				"required": []string{"components"},
			},
		},
		{
			"name":        "generate_report",
			"description": "Generate a self-grounding HIPAA Security Rule guidance report (Markdown) from CloudFormation or Terraform: findings, remediation, and the verbatim CFR inline, ready to hand to a compliance officer. For HTML or CSV output, use the CLI: 'hipaa-assistant report --format html|csv'.",
			"inputSchema": schema("content", stringArg("The infrastructure-as-code to report on (CloudFormation JSON/YAML or Terraform HCL).")),
		},
		{
			"name":        "review_posture",
			"description": "Review the live posture of already-deployed AWS resources against the HIPAA Security Rule. Gather the resources READ-ONLY first (for example via the AWS MCP Server: ListBuckets/GetBucketEncryption, DescribeDBInstances, DescribeVolumes, DescribeSecurityGroups) and pass each as {type, name, properties} using CloudFormation-style types (AWS::S3::Bucket, AWS::RDS::DBInstance, AWS::EC2::Volume, AWS::EC2::SecurityGroup, AWS::CloudTrail::Trail) and property names (BucketEncryption, StorageEncrypted, Encrypted, PubliclyAccessible, SecurityGroupIngress). Returns advisory, cited findings with remediation and verbatim CFR. Not a guarantee of compliance.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"resources": map[string]any{
						"type":        "array",
						"description": "Deployed resources normalized to CloudFormation-style {type, name, properties}.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"type":       map[string]any{"type": "string"},
								"name":       map[string]any{"type": "string"},
								"properties": map[string]any{"type": "object"},
							},
							"required": []string{"type"},
						},
					},
				},
				"required": []string{"resources"},
			},
		},
	}
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var call struct {
		Name      string `json:"name"`
		Arguments struct {
			Query      string         `json:"query"`
			Section    string         `json:"section"`
			Content    string         `json:"content"`
			Components []string       `json:"components"`
			Resources  []liveResource `json:"resources"`
			Findings   []codeFinding  `json:"findings"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return nil, &rpcError{Code: errInvalidParams, Message: "invalid tool arguments"}
	}
	switch call.Name {
	case "find_controls":
		return s.findControls(ctx, call.Arguments.Query), nil
	case "get_regulation":
		return s.getRegulation(ctx, call.Arguments.Section), nil
	case "scan_iac":
		return s.scanIaC(ctx, call.Arguments.Content), nil
	case "review_code":
		return s.reviewCode(ctx, call.Arguments.Findings), nil
	case "review_architecture":
		return s.reviewArchitecture(ctx, call.Arguments.Components), nil
	case "generate_report":
		return s.generateReport(ctx, call.Arguments.Content), nil
	case "review_posture":
		return s.reviewPosture(ctx, call.Arguments.Resources), nil
	default:
		return nil, &rpcError{Code: errMethodNotFound, Message: "unknown tool: " + call.Name}
	}
}

func textResult(text string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
}

func errorResult(text string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": true}
}

func (s *Server) getRegulation(ctx context.Context, section string) map[string]any {
	if strings.TrimSpace(section) == "" {
		return errorResult("Provide a CFR section, e.g. 164.312.")
	}
	sec, err := s.regulations.Section(ctx, section)
	if err != nil {
		return errorResult(fmt.Sprintf("Could not retrieve %s: %v", section, err))
	}
	return textResult(formatSection(sec))
}

func (s *Server) findControls(ctx context.Context, query string) map[string]any {
	if strings.TrimSpace(query) == "" {
		return errorResult("Provide a question or topic, e.g. 'encrypt data at rest'.")
	}
	results := s.retriever.Search(query)
	if len(results) == 0 {
		return textResult(disclaimer + "\n\nNo matching HIPAA Security Rule controls found for: " + query)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nControls relevant to %q:\n", disclaimer, query)
	var sectionsInOrder []string
	seenSection := map[string]bool{}
	for _, r := range results {
		c := r.Control
		if !seenSection[c.Section] {
			seenSection[c.Section] = true
			sectionsInOrder = append(sectionsInOrder, c.Section)
		}
		fmt.Fprintf(&b, "\n[%s] %s (%s)\n  AWS: %s\n  Guidance: %s\n  Sources: %s\n",
			c.Citation, c.Label, c.Designation,
			strings.Join(c.AWSServices, ", "), c.Guidance, catalog.FormatSources(c.Sources))
	}
	s.appendGrounding(ctx, &b, sectionsInOrder)
	return textResult(b.String())
}

// appendGrounding appends the verbatim CFR text for the given sections, in
// order, so every tool result carries its own citations and can be verified or
// pasted into any LLM without losing the grounding.
func (s *Server) appendGrounding(ctx context.Context, b *strings.Builder, sections []string) {
	b.WriteString("\nVerbatim regulation text:\n")
	for _, section := range sections {
		sec, err := s.regulations.Section(ctx, section)
		if err != nil {
			fmt.Fprintf(b, "\n(could not retrieve %s: %v)\n", section, err)
			continue
		}
		b.WriteString("\n" + formatSection(sec))
	}
}

func (s *Server) scanIaC(ctx context.Context, content string) map[string]any {
	if strings.TrimSpace(content) == "" {
		return errorResult("Provide infrastructure-as-code to scan (CloudFormation JSON/YAML or Terraform HCL).")
	}
	findings, err := iac.ScanIaC([]byte(content))
	if err != nil {
		return errorResult("Could not parse the infrastructure-as-code (CloudFormation JSON/YAML or Terraform): " + err.Error())
	}
	return s.findingsResult(ctx, findings,
		"No potential HIPAA Security Rule issues found in the provided CloudFormation. This is not a guarantee of compliance.")
}

// findingsResult formats IaC findings into a cited tool result: each finding
// with its control mapping, then the verbatim CFR for the cited sections.
func (s *Server) findingsResult(ctx context.Context, findings []iac.Finding, emptyMessage string) map[string]any {
	if len(findings) == 0 {
		return textResult(disclaimer + "\n\n" + emptyMessage + "\n\n" + catalog.BAAReminder)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%d potential HIPAA Security Rule issue(s):\n", disclaimer, len(findings))
	var sectionsInOrder []string
	seenSection := map[string]bool{}
	for _, f := range findings {
		fmt.Fprintf(&b, "\n[%s] %s", f.Citation, f.Resource)
		if f.Type != "" {
			fmt.Fprintf(&b, " (%s)", f.Type)
		}
		fmt.Fprintf(&b, "\n  Issue: %s\n  Remediation: %s\n", f.Issue, f.Remediation)
		if control, ok := catalog.ByCitation(f.Citation); ok {
			fmt.Fprintf(&b, "  Control: %s (%s)\n  AWS: %s\n  Sources: %s\n",
				control.Label, control.Designation, strings.Join(control.AWSServices, ", "),
				catalog.FormatSources(control.Sources))
			if !seenSection[control.Section] {
				seenSection[control.Section] = true
				sectionsInOrder = append(sectionsInOrder, control.Section)
			}
		}
	}
	s.appendGrounding(ctx, &b, sectionsInOrder)
	b.WriteString("\n" + catalog.BAAReminder + "\n")
	return textResult(b.String())
}

// reviewCode grounds the assistant's code review. With no findings it returns
// the cited checklist of concerns to look for; with findings it returns them as
// structured, cited output, validating each citation against a real control and
// appending the verbatim CFR. The assistant performs the analysis (judging
// whether a path handles ePHI); this enforces the citations and grounding.
func (s *Server) reviewCode(ctx context.Context, findings []codeFinding) map[string]any {
	var b strings.Builder
	var sectionsInOrder []string
	seenSection := map[string]bool{}
	addSection := func(citation string) {
		if control, ok := catalog.ByCitation(citation); ok && !seenSection[control.Section] {
			seenSection[control.Section] = true
			sectionsInOrder = append(sectionsInOrder, control.Section)
		}
	}

	if len(findings) == 0 {
		fmt.Fprintf(&b, "%s\n\nReview the application source for these HIPAA Security Rule concerns, then call review_code "+
			"again with the issues you find (each tagged with its control citation) to ground them:\n", disclaimer)
		for _, c := range code.Concerns() {
			fmt.Fprintf(&b, "\n[%s] %s\n  Look for: %s\n", c.Citation, c.Topic, c.LookFor)
			addSection(c.Citation)
		}
		s.appendGrounding(ctx, &b, sectionsInOrder)
		return textResult(b.String())
	}

	fmt.Fprintf(&b, "%s\n\n%d code finding(s), grounded to the HIPAA Security Rule:\n", disclaimer, len(findings))
	for _, f := range findings {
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
		addSection(f.Citation)
	}
	s.appendGrounding(ctx, &b, sectionsInOrder)
	return textResult(b.String())
}

func (s *Server) reviewArchitecture(ctx context.Context, components []string) map[string]any {
	if len(components) == 0 {
		return errorResult("Provide the components identified in the architecture, for example " +
			"[\"Amazon S3 (patient records)\", \"public Application Load Balancer\", \"Amazon RDS\"].")
	}
	notes := arch.Review(components)

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nHIPAA Security Rule controls that apply to this architecture (advisory; confirm in your environment):\n", disclaimer)
	var sectionsInOrder []string
	seenSection := map[string]bool{}
	for _, n := range notes {
		fmt.Fprintf(&b, "\n[%s] %s", n.Citation, n.Reason)
		if control, ok := catalog.ByCitation(n.Citation); ok {
			fmt.Fprintf(&b, "\n  Control: %s (%s)\n  Sources: %s\n",
				control.Label, control.Designation, catalog.FormatSources(control.Sources))
			if !seenSection[control.Section] {
				seenSection[control.Section] = true
				sectionsInOrder = append(sectionsInOrder, control.Section)
			}
		} else {
			b.WriteString("\n")
		}
	}

	s.appendGrounding(ctx, &b, sectionsInOrder)
	return textResult(b.String())
}

func (s *Server) reviewPosture(ctx context.Context, resources []liveResource) map[string]any {
	if len(resources) == 0 {
		return errorResult("Provide the deployed resources to review, each as {type, name, properties}. " +
			"Gather them read-only first (for example via the AWS MCP Server).")
	}
	normalized := make([]iac.Resource, 0, len(resources))
	for _, r := range resources {
		normalized = append(normalized, iac.Resource{Name: r.Name, Type: r.Type, Properties: r.Properties})
	}
	findings := iac.ScanCloudFormation(normalized)
	return s.findingsResult(ctx, findings,
		"No potential HIPAA Security Rule issues found in the provided resources. This is not a guarantee of compliance.")
}

func (s *Server) generateReport(ctx context.Context, content string) map[string]any {
	if strings.TrimSpace(content) == "" {
		return errorResult("Provide infrastructure-as-code (CloudFormation or Terraform) to report on.")
	}
	findings, err := iac.ScanIaC([]byte(content))
	if err != nil {
		return errorResult("Could not parse the infrastructure-as-code: " + err.Error())
	}
	items := make([]report.Item, 0, len(findings))
	for _, f := range findings {
		source := f.Resource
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
	markdown, err := report.Markdown(ctx, items, s.regulations)
	if err != nil {
		return errorResult("Could not build the report: " + err.Error())
	}
	return textResult(markdown)
}

func formatSection(sec *cfr.Section) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%s\nCitation: %s | Version: %s | Source: %s\n\n%s\n",
		disclaimer, sec.Heading, sec.Citation, sec.VersionDate, sec.SourceURL,
		strings.Join(sec.Paragraphs, "\n\n"))
	return b.String()
}
