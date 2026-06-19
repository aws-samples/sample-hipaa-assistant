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
	if !contains(got["db"], "164.312(a)(2)(iv)") || !contains(got["db"], "164.312(a)(1)") {
		t.Errorf("db: expected encryption and access-control findings, got %v", got["db"])
	}
	if !contains(got["open"], "164.312(a)(1)") {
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
		"OpenSg":     "164.312(a)(1)",     // open ingress = access control
		"(template)": "164.312(b)",        // no CloudTrail
	}
	for resource, citation := range expect {
		if !contains(got[resource], citation) {
			t.Errorf("%s: expected finding %s, got %v", resource, citation, got[resource])
		}
	}
	// The RDS instance is both unencrypted (at rest) and public (access control).
	if !contains(got["Db"], "164.312(a)(2)(iv)") || !contains(got["Db"], "164.312(a)(1)") {
		t.Errorf("Db: expected both encryption and access-control findings, got %v", got["Db"])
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

func TestScanFlagsBackupGapsCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Db":    {"Type": "AWS::RDS::DBInstance", "Properties": {"BackupRetentionPeriod": 0}},
    "Table": {"Type": "AWS::DynamoDB::Table", "Properties": {}},
    "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	got := citationsByResource(scanCFN(t, cfn))
	if !contains(got["Db"], "164.308(a)(7)(ii)(A)") {
		t.Errorf("Db: expected data-backup finding, got %v", got["Db"])
	}
	if !contains(got["Table"], "164.308(a)(7)(ii)(A)") {
		t.Errorf("Table: expected point-in-time recovery finding, got %v", got["Table"])
	}
}

func TestCleanBackupsNoFindingsCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Db":    {"Type": "AWS::RDS::DBInstance", "Properties": {"StorageEncrypted": true, "BackupRetentionPeriod": 7}},
    "Table": {"Type": "AWS::DynamoDB::Table", "Properties": {"PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": true}}},
    "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	if f := scanCFN(t, cfn); len(f) != 0 {
		t.Errorf("expected no findings for backed-up resources, got %v", f)
	}
}

// An absent BackupRetentionPeriod must not be flagged (CloudFormation defaults
// it to enabled); only an explicit 0 is a gap.
func TestAbsentBackupRetentionNotFlaggedCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Db":    {"Type": "AWS::RDS::DBInstance", "Properties": {"StorageEncrypted": true}},
    "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	for _, f := range scanCFN(t, cfn) {
		if f.Citation == "164.308(a)(7)(ii)(A)" {
			t.Errorf("absent BackupRetentionPeriod should not be flagged, got %+v", f)
		}
	}
}

func TestScanFlagsBackupGapsTerraform(t *testing.T) {
	const tf = `
resource "aws_db_instance" "db" {
  backup_retention_period = 0
}
resource "aws_dynamodb_table" "t" {
  name = "phi"
}
resource "aws_cloudtrail" "trail" {
  name = "main"
}
`
	resources, err := ParseTerraform([]byte(tf))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := citationsByResource(ScanTerraform(resources))
	if !contains(got["db"], "164.308(a)(7)(ii)(A)") {
		t.Errorf("db: expected data-backup finding, got %v", got["db"])
	}
	if !contains(got["t"], "164.308(a)(7)(ii)(A)") {
		t.Errorf("t: expected point-in-time recovery finding, got %v", got["t"])
	}
}

func TestCleanBackupsNoFindingsTerraform(t *testing.T) {
	const tf = `
resource "aws_db_instance" "db" {
  storage_encrypted       = true
  backup_retention_period = 7
}
resource "aws_dynamodb_table" "t" {
  name = "phi"
  point_in_time_recovery {
    enabled = true
  }
}
resource "aws_cloudtrail" "trail" {
  name = "main"
}
`
	resources, err := ParseTerraform([]byte(tf))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if f := ScanTerraform(resources); len(f) != 0 {
		t.Errorf("expected no findings for backed-up resources, got %v", f)
	}
}

func TestIsZeroNumber(t *testing.T) {
	cases := []struct {
		in   any
		want bool
	}{
		{0, true}, {int64(0), true}, {float64(0), true}, {"0", true}, {" 0 ", true},
		{7, false}, {float64(7), false}, {"7", false}, {nil, false}, {"", false}, {true, false},
	}
	for _, c := range cases {
		if got := isZeroNumber(c.in); got != c.want {
			t.Errorf("isZeroNumber(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestScanFlagsOpenSearchGapsCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Search": {"Type": "AWS::OpenSearchService::Domain", "Properties": {}},
    "Trail":  {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	got := citationsByResource(scanCFN(t, cfn))
	for _, want := range []string{"164.312(a)(2)(iv)", "164.312(e)(2)(ii)"} {
		if !contains(got["Search"], want) {
			t.Errorf("Search: expected %s, got %v", want, got["Search"])
		}
	}
}

func TestCleanOpenSearchNoFindingsCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Search": {"Type": "AWS::OpenSearchService::Domain", "Properties": {
      "EncryptionAtRestOptions": {"Enabled": true},
      "NodeToNodeEncryptionOptions": {"Enabled": true},
      "DomainEndpointOptions": {"EnforceHTTPS": true}
    }},
    "Trail":  {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	if f := scanCFN(t, cfn); len(f) != 0 {
		t.Errorf("expected no findings for a hardened OpenSearch domain, got %v", f)
	}
}

func TestScanFlagsSageMakerDirectInternetCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Nb":    {"Type": "AWS::SageMaker::NotebookInstance", "Properties": {"DirectInternetAccess": "Enabled"}},
    "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	if !contains(citationsByResource(scanCFN(t, cfn))["Nb"], "164.312(a)(1)") {
		t.Error("expected SageMaker DirectInternetAccess=Enabled to be flagged under 164.312(a)(1)")
	}
	const disabled = `{
  "Resources": {
    "Nb":    {"Type": "AWS::SageMaker::NotebookInstance", "Properties": {"DirectInternetAccess": "Disabled"}},
    "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	if f := scanCFN(t, disabled); len(f) != 0 {
		t.Errorf("DirectInternetAccess=Disabled should not be flagged, got %v", f)
	}
}

func TestScanFlagsOpenSearchAndSageMakerTerraform(t *testing.T) {
	const tf = `
resource "aws_opensearch_domain" "search" {
  domain_name = "phi"
}
resource "aws_sagemaker_notebook_instance" "nb" {
  name                  = "phi"
  direct_internet_access = "Enabled"
}
resource "aws_cloudtrail" "trail" {
  name = "main"
}
`
	resources, err := ParseTerraform([]byte(tf))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := citationsByResource(ScanTerraform(resources))
	for _, want := range []string{"164.312(a)(2)(iv)", "164.312(e)(2)(ii)"} {
		if !contains(got["search"], want) {
			t.Errorf("search: expected %s, got %v", want, got["search"])
		}
	}
	if !contains(got["nb"], "164.312(a)(1)") {
		t.Errorf("nb: expected direct_internet_access finding, got %v", got["nb"])
	}
}

func TestScanFlagsBedrockAndSageMakerDomainCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Agent":  {"Type": "AWS::Bedrock::Agent", "Properties": {"AgentName": "a"}},
    "Guard":  {"Type": "AWS::Bedrock::Guardrail", "Properties": {"Name": "g"}},
    "Studio": {"Type": "AWS::SageMaker::Domain", "Properties": {}},
    "Trail":  {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	got := citationsByResource(scanCFN(t, cfn))
	if !contains(got["Agent"], "164.312(a)(2)(iv)") {
		t.Errorf("Agent: expected customer-managed-key advisory, got %v", got["Agent"])
	}
	if !contains(got["Guard"], "164.312(a)(2)(iv)") {
		t.Errorf("Guard: expected customer-managed-key advisory, got %v", got["Guard"])
	}
	// SageMaker domain with no VpcOnly and no CMK: a network (access control) and an at-rest finding.
	if !contains(got["Studio"], "164.312(a)(1)") || !contains(got["Studio"], "164.312(a)(2)(iv)") {
		t.Errorf("Studio: expected network and at-rest findings, got %v", got["Studio"])
	}
}

func TestCleanBedrockAndSageMakerDomainCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Agent":  {"Type": "AWS::Bedrock::Agent", "Properties": {"CustomerEncryptionKeyArn": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Guard":  {"Type": "AWS::Bedrock::Guardrail", "Properties": {"KmsKeyArn": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Studio": {"Type": "AWS::SageMaker::Domain", "Properties": {"AppNetworkAccessType": "VpcOnly", "KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Trail":  {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	if f := scanCFN(t, cfn); len(f) != 0 {
		t.Errorf("expected no findings for CMK-encrypted, VpcOnly resources, got %v", f)
	}
}

func TestScanFlagsBedrockAndSageMakerDomainTerraform(t *testing.T) {
	const tf = `
resource "aws_bedrockagent_agent" "a" {
  agent_name = "a"
}
resource "aws_bedrock_guardrail" "g" {
  name = "g"
}
resource "aws_sagemaker_domain" "studio" {
  domain_name = "phi"
}
resource "aws_cloudtrail" "trail" {
  name = "main"
}
`
	resources, err := ParseTerraform([]byte(tf))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := citationsByResource(ScanTerraform(resources))
	if !contains(got["a"], "164.312(a)(2)(iv)") {
		t.Errorf("a: expected customer-managed-key advisory, got %v", got["a"])
	}
	if !contains(got["g"], "164.312(a)(2)(iv)") {
		t.Errorf("g: expected customer-managed-key advisory, got %v", got["g"])
	}
	if !contains(got["studio"], "164.312(a)(1)") || !contains(got["studio"], "164.312(a)(2)(iv)") {
		t.Errorf("studio: expected network and at-rest findings, got %v", got["studio"])
	}
}

func TestEligibilityFlagsNonEligibleService(t *testing.T) {
	// SimpleDB is a real AWS service that is not on the HIPAA Eligible list.
	const cfn = `{
  "Resources": {
    "Store": {"Type": "AWS::SimpleDB::Domain", "Properties": {}},
    "Ok":    {"Type": "AWS::S3::Bucket", "Properties": {"BucketEncryption": {}}},
    "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	got := citationsByResource(scanCFN(t, cfn))
	if !contains(got["Store"], "164.308(b)(1)") {
		t.Errorf("Store: expected HIPAA-eligibility finding for SimpleDB, got %v", got["Store"])
	}
	// Eligible services must not be flagged for eligibility.
	if contains(got["Ok"], "164.308(b)(1)") {
		t.Errorf("Ok: S3 is HIPAA-eligible and must not be flagged, got %v", got["Ok"])
	}
}

func TestEligibilityOneFindingPerService(t *testing.T) {
	const cfn = `{
  "Resources": {
    "A":     {"Type": "AWS::SimpleDB::Domain", "Properties": {}},
    "B":     {"Type": "AWS::SimpleDB::Domain", "Properties": {}},
    "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	count := 0
	for _, f := range scanCFN(t, cfn) {
		if f.Citation == "164.308(b)(1)" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly one eligibility finding per distinct service, got %d", count)
	}
}

func TestCfnServiceToken(t *testing.T) {
	cases := []struct{ in, want string }{
		{"AWS::S3::Bucket", "S3"},
		{"AWS::OpenSearchService::Domain", "OpenSearchService"},
		{"Custom::MyResource", ""},
		{"AWS::S3", ""},
	}
	for _, c := range cases {
		if got := cfnServiceToken(c.in); got != c.want {
			t.Errorf("cfnServiceToken(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestScanFlagsNewGenAIResourcesCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Runtime":  {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": {"NetworkConfiguration": {"NetworkMode": "PUBLIC"}}},
    "Endpoint": {"Type": "AWS::SageMaker::EndpointConfig", "Properties": {}},
    "Search":   {"Type": "AWS::Kendra::Index", "Properties": {}},
    "Trail":    {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	got := citationsByResource(scanCFN(t, cfn))
	if !contains(got["Runtime"], "164.312(a)(1)") {
		t.Errorf("Runtime: expected NetworkMode PUBLIC access-control finding, got %v", got["Runtime"])
	}
	if !contains(got["Endpoint"], "164.312(a)(2)(iv)") {
		t.Errorf("Endpoint: expected customer-managed-key advisory, got %v", got["Endpoint"])
	}
	if !contains(got["Search"], "164.312(a)(2)(iv)") {
		t.Errorf("Search (Kendra): expected customer-managed-key advisory, got %v", got["Search"])
	}
}

func TestCleanNewGenAIResourcesCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Runtime":  {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": {"NetworkConfiguration": {"NetworkMode": "VPC"}}},
    "Endpoint": {"Type": "AWS::SageMaker::EndpointConfig", "Properties": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Search":   {"Type": "AWS::Kendra::Index", "Properties": {"ServerSideEncryptionConfiguration": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}}},
    "Trail":    {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	if f := scanCFN(t, cfn); len(f) != 0 {
		t.Errorf("expected no findings for VPC-mode and CMK-encrypted GenAI resources, got %v", f)
	}
}

func TestScanFlagsNewGenAIResourcesTerraform(t *testing.T) {
	const tf = `
resource "aws_sagemaker_endpoint_configuration" "ep" {
  name = "phi"
}
resource "aws_kendra_index" "idx" {
  name = "phi"
}
resource "aws_cloudtrail" "trail" {
  name = "main"
}
`
	resources, err := ParseTerraform([]byte(tf))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := citationsByResource(ScanTerraform(resources))
	if !contains(got["ep"], "164.312(a)(2)(iv)") {
		t.Errorf("ep: expected customer-managed-key advisory, got %v", got["ep"])
	}
	if !contains(got["idx"], "164.312(a)(2)(iv)") {
		t.Errorf("idx: expected customer-managed-key advisory, got %v", got["idx"])
	}
}

func TestScanFlagsHCLSDataStoresCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Fhir":    {"Type": "AWS::HealthLake::FHIRDatastore", "Properties": {}},
    "Imaging": {"Type": "AWS::HealthImaging::Datastore", "Properties": {}},
    "Genomic": {"Type": "AWS::Omics::SequenceStore", "Properties": {}},
    "Aurora":  {"Type": "AWS::RDS::DBCluster", "Properties": {"BackupRetentionPeriod": 0}},
    "Trail":   {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	got := citationsByResource(scanCFN(t, cfn))
	if !contains(got["Fhir"], "164.312(a)(2)(iv)") {
		t.Errorf("Fhir: expected encryption-at-rest advisory, got %v", got["Fhir"])
	}
	if !contains(got["Imaging"], "164.312(a)(2)(iv)") {
		t.Errorf("Imaging: expected encryption-at-rest advisory, got %v", got["Imaging"])
	}
	if !contains(got["Genomic"], "164.312(a)(2)(iv)") {
		t.Errorf("Genomic: expected encryption-at-rest advisory, got %v", got["Genomic"])
	}
	// Aurora cluster: unencrypted at rest AND backups disabled.
	if !contains(got["Aurora"], "164.312(a)(2)(iv)") || !contains(got["Aurora"], "164.308(a)(7)(ii)(A)") {
		t.Errorf("Aurora: expected encryption and backup findings, got %v", got["Aurora"])
	}
	// HCLS services must not be flagged as non-eligible.
	for _, r := range []string{"Fhir", "Imaging", "Genomic"} {
		if contains(got[r], "164.308(b)(1)") {
			t.Errorf("%s: HCLS service should be recognized as HIPAA-eligible, got %v", r, got[r])
		}
	}
}

func TestCleanHCLSDataStoresCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Fhir":    {"Type": "AWS::HealthLake::FHIRDatastore", "Properties": {"SseConfiguration": {"KmsEncryptionConfig": {"CmkType": "CUSTOMER_MANAGED_KMS_KEY"}}}},
    "Imaging": {"Type": "AWS::HealthImaging::Datastore", "Properties": {"KmsKeyArn": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Genomic": {"Type": "AWS::Omics::SequenceStore", "Properties": {"SseConfig": {"Type": "KMS"}}},
    "Aurora":  {"Type": "AWS::RDS::DBCluster", "Properties": {"StorageEncrypted": true, "BackupRetentionPeriod": 7}},
    "Trail":   {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	if f := scanCFN(t, cfn); len(f) != 0 {
		t.Errorf("expected no findings for encrypted, backed-up HCLS data stores, got %v", f)
	}
}

func TestScanFlagsAuroraTerraform(t *testing.T) {
	const tf = `
resource "aws_rds_cluster" "vectors" {
  engine                  = "aurora-postgresql"
  storage_encrypted       = false
  backup_retention_period = 0
}
resource "aws_cloudtrail" "trail" {
  name = "main"
}
`
	resources, err := ParseTerraform([]byte(tf))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := citationsByResource(ScanTerraform(resources))
	if !contains(got["vectors"], "164.312(a)(2)(iv)") || !contains(got["vectors"], "164.308(a)(7)(ii)(A)") {
		t.Errorf("vectors: expected encryption and backup findings, got %v", got["vectors"])
	}
}

func TestScanFlagsNeptuneMemoryDBOmicsCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Graph":  {"Type": "AWS::Neptune::DBCluster", "Properties": {"BackupRetentionPeriod": 0}},
    "Cache":  {"Type": "AWS::MemoryDB::Cluster", "Properties": {"TLSEnabled": false}},
    "RefGen": {"Type": "AWS::Omics::ReferenceStore", "Properties": {}},
    "Trail":  {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	got := citationsByResource(scanCFN(t, cfn))
	if !contains(got["Graph"], "164.312(a)(2)(iv)") || !contains(got["Graph"], "164.308(a)(7)(ii)(A)") {
		t.Errorf("Graph (Neptune): expected encryption and backup findings, got %v", got["Graph"])
	}
	if !contains(got["Cache"], "164.312(a)(2)(iv)") || !contains(got["Cache"], "164.312(e)(2)(ii)") {
		t.Errorf("Cache (MemoryDB): expected at-rest and in-transit findings, got %v", got["Cache"])
	}
	if !contains(got["RefGen"], "164.312(a)(2)(iv)") {
		t.Errorf("RefGen (Omics): expected encryption-at-rest advisory, got %v", got["RefGen"])
	}
}

func TestCleanNeptuneMemoryDBOmicsCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Graph":  {"Type": "AWS::Neptune::DBCluster", "Properties": {"StorageEncrypted": true, "BackupRetentionPeriod": 7}},
    "Cache":  {"Type": "AWS::MemoryDB::Cluster", "Properties": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc", "TLSEnabled": true}},
    "RefGen": {"Type": "AWS::Omics::ReferenceStore", "Properties": {"SseConfig": {"Type": "KMS"}}},
    "Trail":  {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	if f := scanCFN(t, cfn); len(f) != 0 {
		t.Errorf("expected no findings for encrypted, backed-up resources, got %v", f)
	}
}

// MemoryDB TLS is on by default; an absent TLSEnabled must not be flagged.
func TestMemoryDBAbsentTLSNotFlaggedCFN(t *testing.T) {
	const cfn = `{
  "Resources": {
    "Cache": {"Type": "AWS::MemoryDB::Cluster", "Properties": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {}}
  }
}`
	for _, f := range scanCFN(t, cfn) {
		if f.Citation == "164.312(e)(2)(ii)" {
			t.Errorf("absent TLSEnabled (defaults true) should not be flagged, got %+v", f)
		}
	}
}

func TestScanFlagsNeptuneMemoryDBTerraform(t *testing.T) {
	const tf = `
resource "aws_neptune_cluster" "graph" {
  storage_encrypted       = false
  backup_retention_period = 0
}
resource "aws_memorydb_cluster" "cache" {
  tls_enabled = false
}
resource "aws_cloudtrail" "trail" {
  name = "main"
}
`
	resources, err := ParseTerraform([]byte(tf))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := citationsByResource(ScanTerraform(resources))
	if !contains(got["graph"], "164.312(a)(2)(iv)") || !contains(got["graph"], "164.308(a)(7)(ii)(A)") {
		t.Errorf("graph: expected encryption and backup findings, got %v", got["graph"])
	}
	if !contains(got["cache"], "164.312(a)(2)(iv)") || !contains(got["cache"], "164.312(e)(2)(ii)") {
		t.Errorf("cache: expected at-rest and in-transit findings, got %v", got["cache"])
	}
}
