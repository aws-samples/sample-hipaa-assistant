package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aws-samples/sample-hipaa-assistant/internal/iac"
)

func sampleResults() []Result {
	return []Result{{Path: "stack.json", Findings: []iac.Finding{
		{Resource: "Bucket", Type: "AWS::S3::Bucket", Citation: "164.312(a)(2)(iv)", Issue: "unencrypted", Remediation: "encrypt"},
		{Resource: iac.TemplateScope, Citation: "164.312(b)", Issue: "no trail", Remediation: "add trail"},
	}}}
}

func TestJSONIsValidAndCited(t *testing.T) {
	out, err := JSON(sampleResults())
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var findings []map[string]any
	if err := json.Unmarshal([]byte(out), &findings); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 findings, got %d", len(findings))
	}
	const want = "https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(a)(2)(iv)"
	if findings[0]["verify"] != want {
		t.Errorf("verify = %v, want the paragraph deep-link %q", findings[0]["verify"], want)
	}
	if findings[0]["file"] != "stack.json" {
		t.Errorf("file = %v, want stack.json", findings[0]["file"])
	}
}

func TestSARIFIsValidWarningLevel(t *testing.T) {
	out, err := SARIF(sampleResults(), "v-test")
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, out)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("version = %v, want 2.1.0", doc["version"])
	}
	for _, want := range []string{
		`"ruleId": "164.312(b)"`,
		`"level": "warning"`,
		`"helpUri"`,
		`"uri": "stack.json"`,
		"v-test",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("SARIF missing %q\n%s", want, out)
		}
	}
}
