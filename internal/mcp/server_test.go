package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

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

func newServer(regs Regulations) *Server {
	return New(regs, retrieval.NewLexical(catalog.Controls()))
}

func run(t *testing.T, srv *Server, request string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(request+"\n"), &out); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return bytes.TrimSpace(out.Bytes())
}

type toolResponse struct {
	Result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code int `json:"code"`
	} `json:"error"`
}

func decodeTool(t *testing.T, raw []byte) toolResponse {
	t.Helper()
	var resp toolResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode: %v (raw: %s)", err, raw)
	}
	return resp
}

func toolText(t *testing.T, raw []byte) string {
	resp := decodeTool(t, raw)
	if len(resp.Result.Content) == 0 {
		t.Fatalf("no content in response: %s", raw)
	}
	return resp.Result.Content[0].Text
}

func TestScanIaCReturnsCitedFindingsWithRemediation(t *testing.T) {
	template := `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{}}}}`
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_iac","arguments":{"content":`+jsonString(template)+`}}}`)
	text := toolText(t, raw)
	for _, want := range []string{
		disclaimer,
		"[164.312(a)(2)(iv)] Data", // unencrypted S3 bucket
		"[164.312(b)] (template)",  // no CloudTrail
		"Remediation:",
		"Control:",
		"Verbatim regulation text:",
		"§ 164.312 Technical safeguards.", // grounding pulled inline
		"Business Associate Addendum",     // standing BAA reminder
	} {
		if !strings.Contains(text, want) {
			t.Errorf("scan_iac output missing %q\n---\n%s", want, text)
		}
	}
}

func TestScanIaCCleanTemplateReportsNoGaps(t *testing.T) {
	template := `{"Resources":{"Data":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{}}},"T":{"Type":"AWS::CloudTrail::Trail","Properties":{}}}}`
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_iac","arguments":{"content":`+jsonString(template)+`}}}`)
	if !strings.Contains(toolText(t, raw), "No potential") {
		t.Error("expected a clean template to report no gaps")
	}
}

func TestScanIaCBadInputIsError(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_iac","arguments":{"content":"not json"}}}`)
	if !decodeTool(t, raw).Result.IsError {
		t.Error("expected isError=true for unparseable input")
	}
}

// jsonString safely encodes a string as a JSON string literal for embedding in
// a request payload.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestReviewCodeIsGroundedAndCited(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"review_code","arguments":{}}}`)
	text := toolText(t, raw)
	for _, want := range []string{
		disclaimer,
		"[164.312(e)(1)]",     // encryption-in-transit concern
		"[164.312(a)(2)(iv)]", // weak-cryptography concern
		"Look for:",
		"Verbatim regulation text:",
		"§ 164.312 Technical safeguards.", // grounding pulled inline
	} {
		if !strings.Contains(text, want) {
			t.Errorf("review_code output missing %q\n---\n%s", want, text)
		}
	}
}

// With findings, review_code grounds them into structured, cited output and
// rejects citations that are not real application-code controls (no fabrication).
func TestReviewCodeGroundsFindings(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"review_code","arguments":{"findings":[{"citation":"164.312(e)(1)","location":"client.go:42","detail":"TLS verification disabled"},{"citation":"164.999(z)","location":"x.go:1","detail":"bogus"}]}}}`)
	text := toolText(t, raw)
	for _, want := range []string{
		"[164.312(e)(1)] client.go:42",
		"Control:",
		"TLS verification disabled",
		"unrecognized: 164.999(z)", // invalid citation flagged, not grounded
		"Verbatim regulation text:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("review_code grounding output missing %q\n---\n%s", want, text)
		}
	}
}

// review_code grounds the assistant's analysis; it returns the cited checklist
// regardless of input (the assistant, not the tool, decides what is a finding).
func TestReviewCodeReturnsChecklistRegardlessOfInput(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"review_code","arguments":{"content":"func add(a, b int) int { return a + b }"}}}`)
	text := toolText(t, raw)
	if !strings.Contains(text, "[164.312(a)(1)]") || !strings.Contains(text, "Look for:") {
		t.Errorf("expected the cited concern checklist regardless of input, got:\n%s", text)
	}
}

func TestReviewArchitectureIsGroundedAndCited(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"review_architecture","arguments":{"components":["Amazon S3 (patient records)","public Application Load Balancer","Amazon RDS"]}}}`)
	text := toolText(t, raw)
	for _, want := range []string{
		disclaimer,
		"[164.312(a)(2)(iv)]", // data stores -> encryption at rest
		"Amazon S3",           // anchored to the component
		"[164.312(b)]",        // audit reminder (no logging component listed)
		"Verbatim regulation text:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("review_architecture output missing %q\n---\n%s", want, text)
		}
	}
}

func TestReviewArchitectureNeedsComponents(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"review_architecture","arguments":{"components":[]}}}`)
	if !decodeTool(t, raw).Result.IsError {
		t.Error("expected isError=true when no components are provided")
	}
}

func TestReviewPostureScansLiveResources(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"review_posture","arguments":{"resources":[{"type":"AWS::RDS::DBInstance","name":"prod-db","properties":{"StorageEncrypted":false}}]}}}`)
	text := toolText(t, raw)
	for _, want := range []string{
		disclaimer,
		"[164.312(a)(2)(iv)] prod-db",
		"[164.312(b)] (template)",
		"Verbatim regulation text:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("review_posture output missing %q\n---\n%s", want, text)
		}
	}
}

func TestReviewPostureNeedsResources(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"review_posture","arguments":{"resources":[]}}}`)
	if !decodeTool(t, raw).Result.IsError {
		t.Error("expected isError=true when no resources are provided")
	}
}

func TestInitializeEchoesProtocolAndServerInfo(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	var resp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Result.ProtocolVersion != "2025-06-18" {
		t.Errorf("protocolVersion = %q, want the client's 2025-06-18", resp.Result.ProtocolVersion)
	}
	if resp.Result.ServerInfo.Name != serverName {
		t.Errorf("serverInfo.name = %q, want %q", resp.Result.ServerInfo.Name, serverName)
	}
}

func TestToolsListHasBothTools(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var resp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	got := map[string]bool{}
	for _, tool := range resp.Result.Tools {
		got[tool.Name] = true
	}
	if !got["find_controls"] || !got["get_regulation"] {
		t.Errorf("tools = %v, want find_controls and get_regulation", got)
	}
}

func TestGetRegulationReturnsCitedVerbatimText(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_regulation","arguments":{"section":"164.312"}}}`)
	text := toolText(t, raw)
	for _, want := range []string{
		disclaimer,
		"§ 164.312 Technical safeguards.",
		"45 CFR 164.312",
		"2026-06-17",
		"https://www.ecfr.gov/current/title-45/section-164.312",
		"Encryption and decryption (Addressable).",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("get_regulation output missing %q", want)
		}
	}
}

func TestFindControlsIsGroundedAndCited(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"find_controls","arguments":{"query":"encrypt patient data at rest"}}}`)
	text := toolText(t, raw)
	for _, want := range []string{
		disclaimer,
		"[164.312(a)(2)(iv)] Encryption and decryption (Addressable)",
		"AWS:",
		"Sources:",
		"Verbatim regulation text:",
		"45 CFR 164.312", // grounding pulled inline
	} {
		if !strings.Contains(text, want) {
			t.Errorf("find_controls output missing %q\n---\n%s", want, text)
		}
	}
}

func TestFindControlsNoMatchStillSafe(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"find_controls","arguments":{"query":"quantum teleportation"}}}`)
	text := toolText(t, raw)
	if !strings.Contains(text, disclaimer) || !strings.Contains(text, "No matching") {
		t.Errorf("expected a safe no-match message, got: %s", text)
	}
}

func TestGetRegulationSurfacesRetrievalErrors(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{err: context.DeadlineExceeded}),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_regulation","arguments":{"section":"164.312"}}}`)
	resp := decodeTool(t, raw)
	if !resp.Result.IsError {
		t.Error("expected isError=true when retrieval fails")
	}
}

func TestNotificationProducesNoResponse(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if len(raw) != 0 {
		t.Errorf("notification should produce no response, got: %s", raw)
	}
}

func TestUnknownMethodReturnsMethodNotFound(t *testing.T) {
	raw := run(t, newServer(fakeRegulations{section: fixtureSection()}),
		`{"jsonrpc":"2.0","id":1,"method":"does/not/exist"}`)
	resp := decodeTool(t, raw)
	if resp.Error == nil || resp.Error.Code != errMethodNotFound {
		t.Errorf("expected method-not-found error, got: %s", raw)
	}
}
