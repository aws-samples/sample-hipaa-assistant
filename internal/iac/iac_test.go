package iac

import (
	"reflect"
	"testing"
)

const templateWithGaps = `{
  "Resources": {
    "RawData":  {"Type": "AWS::S3::Bucket", "Properties": {}},
    "Db":       {"Type": "AWS::RDS::DBInstance", "Properties": {"StorageEncrypted": false, "PubliclyAccessible": true}},
    "OpenSg":   {"Type": "AWS::EC2::SecurityGroup", "Properties": {"SecurityGroupIngress": [{"CidrIp": "0.0.0.0/0"}]}}
  }
}`

const cleanTemplate = `{
  "Resources": {
    "RawData": {"Type": "AWS::S3::Bucket", "Properties": {"BucketEncryption": {"ServerSideEncryptionConfiguration": [{}]}}},
    "Db":      {"Type": "AWS::RDS::DBInstance", "Properties": {"StorageEncrypted": true, "PubliclyAccessible": false}},
    "Trail":   {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`

func scanCFN(t *testing.T, template string) []Finding {
	t.Helper()
	resources, err := ParseCloudFormation([]byte(template))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return ScanCloudFormation(resources)
}

const terraformWithGaps = `
resource "aws_db_instance" "db" {
  storage_encrypted   = false
  publicly_accessible = true
}
resource "aws_security_group" "open" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`

func TestScanTerraformFlagsGaps(t *testing.T) {
	resources, err := ParseTerraform([]byte(terraformWithGaps))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := citationsByResource(ScanTerraform(resources))
	if !contains(got["db"], "164.312(a)(2)(iv)") || !contains(got["db"], "164.312(e)(1)") {
		t.Errorf("db: expected encryption and transmission findings, got %v", got["db"])
	}
	if !contains(got["open"], "164.312(e)(1)") {
		t.Errorf("open: expected open-ingress finding, got %v", got["open"])
	}
	if !contains(got["(template)"], "164.312(b)") {
		t.Errorf("(template): expected audit-control finding, got %v", got["(template)"])
	}
}

func TestScanTerraformCleanHasNoFindings(t *testing.T) {
	clean := `
resource "aws_db_instance" "db" {
  storage_encrypted   = true
  publicly_accessible = false
}
resource "aws_cloudtrail" "trail" {
  name = "main"
}
`
	resources, err := ParseTerraform([]byte(clean))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if findings := ScanTerraform(resources); len(findings) != 0 {
		t.Errorf("expected no findings for clean Terraform, got %v", findings)
	}
}

func TestScanIaCDetectsDialect(t *testing.T) {
	tf, err := ScanIaC([]byte(terraformWithGaps))
	if err != nil {
		t.Fatalf("terraform: %v", err)
	}
	if len(tf) == 0 || tf[0].Type != "aws_db_instance" {
		t.Errorf("expected Terraform findings first, got %v", tf)
	}
	cfn, err := ScanIaC([]byte(templateWithGaps))
	if err != nil {
		t.Fatalf("cloudformation: %v", err)
	}
	if len(cfn) == 0 {
		t.Error("expected CloudFormation findings")
	}
}

func citationsByResource(findings []Finding) map[string][]string {
	byResource := map[string][]string{}
	for _, f := range findings {
		byResource[f.Resource] = append(byResource[f.Resource], f.Citation)
	}
	return byResource
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func TestScanFlagsGapsWithCorrectCitations(t *testing.T) {
	got := citationsByResource(scanCFN(t, templateWithGaps))
	expect := map[string]string{
		"RawData":    "164.312(a)(2)(iv)", // unencrypted S3
		"OpenSg":     "164.312(e)(1)",     // open ingress
		"(template)": "164.312(b)",        // no CloudTrail
	}
	for resource, citation := range expect {
		if !contains(got[resource], citation) {
			t.Errorf("%s: expected finding %s, got %v", resource, citation, got[resource])
		}
	}
	// The RDS instance is both unencrypted and public: two distinct controls.
	if !contains(got["Db"], "164.312(a)(2)(iv)") || !contains(got["Db"], "164.312(e)(1)") {
		t.Errorf("Db: expected both encryption and transmission findings, got %v", got["Db"])
	}
}

func TestCleanTemplateProducesNoFindings(t *testing.T) {
	if findings := scanCFN(t, cleanTemplate); len(findings) != 0 {
		t.Errorf("expected no findings for a clean template, got %v", findings)
	}
}

func TestScanIsDeterministic(t *testing.T) {
	first := scanCFN(t, templateWithGaps)
	second := scanCFN(t, templateWithGaps)
	if !reflect.DeepEqual(first, second) {
		t.Errorf("scan output is not deterministic:\n%v\n%v", first, second)
	}
}

func TestParseCloudFormationError(t *testing.T) {
	if _, err := ParseCloudFormation([]byte("{not valid")); err == nil {
		t.Error("expected error for malformed template")
	}
	if _, err := ParseCloudFormation([]byte("Description: no resources here")); err == nil {
		t.Error("expected error for a template with no Resources section")
	}
}

// YAML templates use short-form intrinsics (!Ref, !Sub) that carry custom tags;
// parsing must tolerate them and still apply the rules.
func TestScanCloudFormationYAML(t *testing.T) {
	const yamlTemplate = `
Resources:
  RawData:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref DataBucketName
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      StorageEncrypted: false
      DBName: !Sub "${Env}-db"
`
	got := citationsByResource(scanCFN(t, yamlTemplate))
	if !contains(got["RawData"], "164.312(a)(2)(iv)") {
		t.Errorf("RawData: expected encryption finding, got %v", got["RawData"])
	}
	if !contains(got["Db"], "164.312(a)(2)(iv)") {
		t.Errorf("Db: expected encryption finding, got %v", got["Db"])
	}
	if !contains(got["(template)"], "164.312(b)") {
		t.Errorf("(template): expected audit-control finding, got %v", got["(template)"])
	}
}

func TestEveryFindingHasCitationAndRemediation(t *testing.T) {
	for _, f := range scanCFN(t, templateWithGaps) {
		if f.Citation == "" {
			t.Errorf("finding for %s has no citation", f.Resource)
		}
		if f.Remediation == "" {
			t.Errorf("finding for %s (%s) has no remediation", f.Resource, f.Citation)
		}
	}
}

func TestIsTrue(t *testing.T) {
	cases := []struct {
		in   any
		want bool
	}{
		{true, true}, {"true", true}, {"TRUE", true},
		{false, false}, {"false", false}, {nil, false}, {"yes", false}, {1, false},
	}
	for _, c := range cases {
		if got := isTrue(c.in); got != c.want {
			t.Errorf("isTrue(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}
