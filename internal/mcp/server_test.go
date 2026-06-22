package mcp

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aws-samples/sample-hipaa-assistant/internal/catalog"
	"github.com/aws-samples/sample-hipaa-assistant/internal/cfr"
	"github.com/aws-samples/sample-hipaa-assistant/internal/retrieval"
)

type fakeRegulations struct {
	section *cfr.Section
	err     error
}

func (f fakeRegulations) Section(context.Context, string) (*cfr.Section, error) {
	return f.section, f.err
}

func fixtureSection() *cfr.Section {
	return &cfr.Section{
		Citation: "45 CFR 164.312",
		Heading:  "§ 164.312 Technical safeguards.",
		Paragraphs: []string{
			"(a)(1) Standard: Access control. Implement technical policies and procedures...",
			"(iv) Encryption and decryption (Addressable). Implement a mechanism to encrypt and decrypt electronic protected health information.",
		},
		VersionDate: "2026-06-17",
		SourceURL:   "https://www.ecfr.gov/current/title-45/section-164.312",
	}
}

// session wires an in-memory MCP client to a server backed by the given
// regulation source, exercising the real SDK transport without a network call.
func session(t *testing.T, regs Regulations) *sdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	srv := New(regs, retrieval.NewLexical(catalog.Controls())).MCPServer()
	clientTransport, serverTransport := sdk.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "test"}, nil).
		Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// callText calls a tool and returns its text content and whether it is a
// tool-level error.
func callText(t *testing.T, cs *sdk.ClientSession, name string, args any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("call %s: no content", name)
	}
	tc, ok := res.Content[0].(*sdk.TextContent)
	if !ok {
		t.Fatalf("call %s: content[0] is %T, want *TextContent", name, res.Content[0])
	}
	return tc.Text, res.IsError
}

func wantAll(t *testing.T, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("output missing %q\n---\n%s", want, text)
		}
	}
}

func TestScanIaCReturnsCitedFindingsWithRemediation(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "review_infra", map[string]any{
		"content": `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{}}}}`,
	})
	wantAll(t, text,
		disclaimer,
		"[164.312(a)(2)(iv)] Data", // unencrypted S3 bucket
		"[164.312(b)] (template)",  // no CloudTrail
		"Recommendation:",
		"Control:",
		"Verbatim regulation text:",
		"§ 164.312 Technical safeguards.", // grounding pulled inline
		"Business Associate Addendum",     // standing BAA reminder
	)
}

func TestScanIaCCleanTemplateReportsNoGaps(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "review_infra", map[string]any{
		"content": `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{}}},"T":{"Type":"AWS::CloudTrail::Trail","Properties":{}}}}`,
	})
	if !strings.Contains(text, "No potential") {
		t.Error("expected a clean template to report no gaps")
	}
}

func TestScanIaCBadInputIsError(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	_, isErr := callText(t, cs, "review_infra", map[string]any{"content": "not json"})
	if !isErr {
		t.Error("expected isError=true for unparseable input")
	}
}

func TestReviewCodeReturnsCitedChecklist(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "review_code", map[string]any{})
	wantAll(t, text,
		disclaimer,
		"[164.312(e)(1)]",     // encryption-in-transit concern
		"[164.312(a)(2)(iv)]", // weak-cryptography concern
		"Look for:",
		"Verbatim regulation text:",
		"§ 164.312 Technical safeguards.", // grounding pulled inline
	)
}

// With findings, review_code grounds them into structured, cited output and
// rejects citations that are not real application-code controls (no fabrication).
func TestReviewCodeGroundsFindings(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "review_code", map[string]any{
		"findings": []map[string]any{
			{"citation": "164.312(e)(1)", "location": "client.go:42", "detail": "TLS verification disabled"},
			{"citation": "164.999(z)", "location": "x.go:1", "detail": "bogus"},
		},
	})
	wantAll(t, text,
		"[164.312(e)(1)] client.go:42",
		"Control:",
		"TLS verification disabled",
		"unrecognized: 164.999(z)", // invalid citation flagged, not grounded
		"Verbatim regulation text:",
	)
}

func TestReviewArchitectureIsGroundedAndCited(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "review_architecture", map[string]any{
		"components": []string{"Amazon S3 (patient records)", "public Application Load Balancer", "Amazon RDS"},
	})
	wantAll(t, text,
		disclaimer,
		"[164.312(a)(2)(iv)]", // data stores -> encryption at rest
		"Amazon S3",           // anchored to the component
		"[164.312(b)]",        // audit reminder (no logging component listed)
		"Verbatim regulation text:",
	)
}

func TestReviewArchitectureNeedsComponents(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	_, isErr := callText(t, cs, "review_architecture", map[string]any{"components": []string{}})
	if !isErr {
		t.Error("expected isError=true when no components are provided")
	}
}

func TestReviewPostureScansLiveResources(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "review_posture", map[string]any{
		"resources": []map[string]any{
			{"type": "AWS::RDS::DBInstance", "name": "prod-db", "properties": map[string]any{"StorageEncrypted": false}},
		},
	})
	wantAll(t, text,
		disclaimer,
		"[164.312(a)(2)(iv)] prod-db",
		"[164.312(b)] (template)",
		"Verbatim regulation text:",
	)
}

func TestReviewPostureNeedsResources(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	_, isErr := callText(t, cs, "review_posture", map[string]any{"resources": []map[string]any{}})
	if !isErr {
		t.Error("expected isError=true when no resources are provided")
	}
}

func TestGetRegulationReturnsCitedVerbatimText(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "get_regulation", map[string]any{"section": "164.312"})
	wantAll(t, text,
		disclaimer,
		"§ 164.312 Technical safeguards.",
		"45 CFR 164.312",
		"2026-06-17",
		"https://www.ecfr.gov/current/title-45/section-164.312",
		"Encryption and decryption (Addressable).",
	)
}

func TestGetRegulationSurfacesRetrievalErrors(t *testing.T) {
	cs := session(t, fakeRegulations{err: context.DeadlineExceeded})
	_, isErr := callText(t, cs, "get_regulation", map[string]any{"section": "164.312"})
	if !isErr {
		t.Error("expected isError=true when retrieval fails")
	}
}

func TestFindControlsIsGroundedAndCited(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "find_controls", map[string]any{"query": "encrypt patient data at rest"})
	wantAll(t, text,
		disclaimer,
		"[164.312(a)(2)(iv)] Encryption and decryption (Addressable)",
		"AWS:",
		"Sources:",
		"Verbatim regulation text:",
		"45 CFR 164.312", // grounding pulled inline
	)
}

func TestFindControlsNoMatchStillSafe(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "find_controls", map[string]any{"query": "quantum teleportation"})
	if !strings.Contains(text, disclaimer) || !strings.Contains(text, "No matching") {
		t.Errorf("expected a safe no-match message, got: %s", text)
	}
}

// All seven tools are registered and advertised over the protocol.
func TestToolsAreRegistered(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	got := map[string]bool{}
	for _, tool := range res.Tools {
		got[tool.Name] = true
	}
	for _, want := range []string{
		"find_controls", "get_regulation", "review_infra", "review_code",
		"review_architecture", "review_posture", "generate_report",
	} {
		if !got[want] {
			t.Errorf("tool %q not registered; got %v", want, got)
		}
	}
}
