package mcp

import (
	"context"
	"os"
	"path/filepath"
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
		"[164.312(a)(2)(iv)] Data",   // unencrypted S3 bucket
		"[164.312(b)] Account-level", // no CloudTrail
		"Recommendation:",
		"Control:",
		"Verify: https://www.ecfr.gov", // finding-level link to the eCFR paragraph
		"Verbatim regulation text:",
		"§ 164.312 Technical safeguards.", // grounding pulled inline
		"Business Associate Addendum",     // standing BAA reminder
	)
}

func TestScanIaCCleanTemplateReportsNoGaps(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	text, _ := callText(t, cs, "review_infra", map[string]any{
		"content": `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{},"VersioningConfiguration":{"Status":"Enabled"}}},"T":{"Type":"AWS::CloudTrail::Trail","Properties":{"EnableLogFileValidation":true,"IsMultiRegionTrail":true,"CloudWatchLogsLogGroupArn":"arn:x","KMSKeyId":"arn:x"}}}}`,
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

// With findings, review_code verifies each quote against the named file: a
// finding whose quote is verbatim is grounded into structured, cited output; a
// recognized citation whose quote is not in the file is marked unverified; and a
// citation that is not a real application-code control is rejected. Grounding
// (verbatim CFR) appears only because at least one finding verified.
func TestReviewCodeVerifiesQuotesAndGrounds(t *testing.T) {
	cs := session(t, fakeRegulations{section: fixtureSection()})
	dir := t.TempDir()
	file := filepath.Join(dir, "client.go")
	if err := os.WriteFile(file, []byte("cfg := &tls.Config{InsecureSkipVerify: true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	text, _ := callText(t, cs, "review_code", map[string]any{
		"findings": []map[string]any{
			// verified: the quote is verbatim in the file
			{"citation": "164.312(e)(1)", "file": file, "location": "client.go:1", "quote": "InsecureSkipVerify: true", "detail": "TLS verification disabled"},
			// recognized citation but the quote is not in the file
			{"citation": "164.312(a)(1)", "file": file, "location": "client.go:9", "quote": "password = \"hunter2\"", "detail": "hardcoded secret"},
			// not a real application-code control
			{"citation": "164.999(z)", "location": "x.go:1", "detail": "bogus"},
		},
	})
	wantAll(t, text,
		"1 verified against the source, 2 unverified",
		"Verified (quote confirmed verbatim",
		"[164.312(e)(1)] client.go:1",
		"InsecureSkipVerify: true",
		"Verify: https://www.ecfr.gov", // finding-level link, aligned with review_infra
		"Unverified (",
		"quote not found verbatim in",
		"unrecognized: 164.999(z)",
		"Verbatim regulation text:", // grounded because the first finding verified
	)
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
		"generate_report",
	} {
		if !got[want] {
			t.Errorf("tool %q not registered; got %v", want, got)
		}
	}
}
