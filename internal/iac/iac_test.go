package iac

import (
	"reflect"
	"strings"
	"testing"
)

func scanCFN(t *testing.T, template string) []Finding {
	t.Helper()
	resources, err := ParseCloudFormation([]byte(template))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return ScanCloudFormation(resources)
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

// TestCloudFormationRules exercises every CloudFormation rule: a single-resource
// template whose configuration is non-compliant must produce the expected
// citation(s) on that resource. (Each template also raises the template-level
// audit finding, which is asserted separately.)
func TestCloudFormationRules(t *testing.T) {
	cases := []struct {
		name  string
		typ   string
		props string
		want  []string
	}{
		{"S3 no encryption", "AWS::S3::Bucket", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"RDS unencrypted", "AWS::RDS::DBInstance", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"RDS publicly accessible", "AWS::RDS::DBInstance", `{"StorageEncrypted": true, "PubliclyAccessible": true}`, []string{"164.312(a)(1)"}},
		{"RDS backups disabled", "AWS::RDS::DBInstance", `{"StorageEncrypted": true, "BackupRetentionPeriod": 0}`, []string{"164.308(a)(7)(ii)(A)"}},
		{"EBS unencrypted", "AWS::EC2::Volume", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"open security group", "AWS::EC2::SecurityGroup", `{"SecurityGroupIngress": [{"CidrIp": "0.0.0.0/0"}]}`, []string{"164.312(a)(1)"}},
		{"DynamoDB no point-in-time recovery", "AWS::DynamoDB::Table", `{}`, []string{"164.308(a)(7)(ii)(A)"}},
		{"OpenSearch unencrypted", "AWS::OpenSearchService::Domain", `{}`, []string{"164.312(a)(2)(iv)", "164.312(e)(2)(ii)"}},
		{"SageMaker notebook internet", "AWS::SageMaker::NotebookInstance", `{"DirectInternetAccess": "Enabled"}`, []string{"164.312(a)(1)"}},
		{"SageMaker domain public and no CMK", "AWS::SageMaker::Domain", `{}`, []string{"164.312(a)(1)", "164.312(a)(2)(iv)"}},
		{"Bedrock agent no CMK", "AWS::Bedrock::Agent", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"Bedrock guardrail no CMK", "AWS::Bedrock::Guardrail", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"AgentCore public network mode", "AWS::BedrockAgentCore::Runtime", `{"NetworkConfiguration": {"NetworkMode": "PUBLIC"}}`, []string{"164.312(a)(1)"}},
		{"SageMaker endpoint no CMK", "AWS::SageMaker::EndpointConfig", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"Kendra index no CMK", "AWS::Kendra::Index", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"HealthLake FHIR no SSE", "AWS::HealthLake::FHIRDatastore", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"HealthImaging no CMK", "AWS::HealthImaging::Datastore", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"HealthOmics sequence store no SSE", "AWS::Omics::SequenceStore", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"HealthOmics reference store no SSE", "AWS::Omics::ReferenceStore", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"Aurora unencrypted and backups off", "AWS::RDS::DBCluster", `{"BackupRetentionPeriod": 0}`, []string{"164.312(a)(2)(iv)", "164.308(a)(7)(ii)(A)"}},
		{"Neptune unencrypted and backups off", "AWS::Neptune::DBCluster", `{"BackupRetentionPeriod": 0}`, []string{"164.312(a)(2)(iv)", "164.308(a)(7)(ii)(A)"}},
		{"MemoryDB no CMK and TLS off", "AWS::MemoryDB::Cluster", `{"TLSEnabled": false}`, []string{"164.312(a)(2)(iv)", "164.312(e)(2)(ii)"}},
		{"CloudTrail no log file validation", "AWS::CloudTrail::Trail", `{}`, []string{"164.312(b)"}},
		{"CloudTrail no KMS key", "AWS::CloudTrail::Trail", `{"EnableLogFileValidation": true, "IsMultiRegionTrail": true, "CloudWatchLogsLogGroupArn": "arn:x"}`, []string{"164.312(a)(2)(iv)"}},
		{"EFS unencrypted", "AWS::EFS::FileSystem", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"FSx no CMK", "AWS::FSx::FileSystem", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"Logs group no CMK", "AWS::Logs::LogGroup", `{}`, []string{"164.312(a)(2)(iv)"}},
		{"S3 public ACL", "AWS::S3::Bucket", `{"BucketEncryption": {}, "VersioningConfiguration": {"Status": "Enabled"}, "AccessControl": "PublicRead"}`, []string{"164.312(a)(1)"}},
		{"S3 public-access block disabled", "AWS::S3::Bucket", `{"BucketEncryption": {}, "VersioningConfiguration": {"Status": "Enabled"}, "PublicAccessBlockConfiguration": {"BlockPublicAcls": false}}`, []string{"164.312(a)(1)"}},
		{"S3 no versioning", "AWS::S3::Bucket", `{"BucketEncryption": {}}`, []string{"164.312(c)(2)"}},
		{"Lambda public URL", "AWS::Lambda::Url", `{"AuthType": "NONE"}`, []string{"164.312(a)(1)"}},
		{"IAM policy wildcard", "AWS::IAM::Policy", `{"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}`, []string{"164.312(a)(1)"}},
		{"IAM managed policy wildcard", "AWS::IAM::ManagedPolicy", `{"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}`, []string{"164.312(a)(1)"}},
		{"IAM role admin attached", "AWS::IAM::Role", `{"ManagedPolicyArns": ["arn:aws:iam::aws:policy/AdministratorAccess"]}`, []string{"164.312(a)(1)"}},
		{"IAM role inline wildcard", "AWS::IAM::Role", `{"Policies": [{"PolicyName": "p", "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}`, []string{"164.312(a)(1)"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tmpl := `{"Resources":{"R":{"Type":"` + c.typ + `","Properties":` + c.props + `}}}`
			got := citationsByResource(scanCFN(t, tmpl))["R"]
			for _, w := range c.want {
				if !contains(got, w) {
					t.Errorf("%s: expected %s, got %v", c.name, w, got)
				}
			}
		})
	}
}

// TestTerraformRules exercises every Terraform rule, mirroring the
// CloudFormation rule table for the dialect's supported resource types.
func TestTerraformRules(t *testing.T) {
	cases := []struct {
		name string
		hcl  string
		want []string
	}{
		{"aws_db_instance unencrypted", `resource "aws_db_instance" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_db_instance public", `resource "aws_db_instance" "r" {
  storage_encrypted   = true
  publicly_accessible = true
}`, []string{"164.312(a)(1)"}},
		{"aws_db_instance backups off", `resource "aws_db_instance" "r" {
  storage_encrypted       = true
  backup_retention_period = 0
}`, []string{"164.308(a)(7)(ii)(A)"}},
		{"aws_ebs_volume unencrypted", `resource "aws_ebs_volume" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_security_group open", `resource "aws_security_group" "r" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}`, []string{"164.312(a)(1)"}},
		{"aws_dynamodb_table no PITR", `resource "aws_dynamodb_table" "r" {}`, []string{"164.308(a)(7)(ii)(A)"}},
		{"aws_opensearch_domain unencrypted", `resource "aws_opensearch_domain" "r" {}`, []string{"164.312(a)(2)(iv)", "164.312(e)(2)(ii)"}},
		{"aws_sagemaker_notebook_instance internet", `resource "aws_sagemaker_notebook_instance" "r" {
  direct_internet_access = "Enabled"
}`, []string{"164.312(a)(1)"}},
		{"aws_sagemaker_domain public and no CMK", `resource "aws_sagemaker_domain" "r" {}`, []string{"164.312(a)(1)", "164.312(a)(2)(iv)"}},
		{"aws_bedrockagent_agent no CMK", `resource "aws_bedrockagent_agent" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_bedrock_guardrail no CMK", `resource "aws_bedrock_guardrail" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_sagemaker_endpoint_configuration no CMK", `resource "aws_sagemaker_endpoint_configuration" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_kendra_index no CMK", `resource "aws_kendra_index" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_rds_cluster unencrypted and backups off", `resource "aws_rds_cluster" "r" {
  storage_encrypted       = false
  backup_retention_period = 0
}`, []string{"164.312(a)(2)(iv)", "164.308(a)(7)(ii)(A)"}},
		{"aws_neptune_cluster unencrypted and backups off", `resource "aws_neptune_cluster" "r" {
  storage_encrypted       = false
  backup_retention_period = 0
}`, []string{"164.312(a)(2)(iv)", "164.308(a)(7)(ii)(A)"}},
		{"aws_memorydb_cluster no CMK and TLS off", `resource "aws_memorydb_cluster" "r" {
  tls_enabled = false
}`, []string{"164.312(a)(2)(iv)", "164.312(e)(2)(ii)"}},
		{"aws_cloudtrail no log file validation", `resource "aws_cloudtrail" "r" {}`, []string{"164.312(b)"}},
		{"aws_cloudtrail no KMS key", `resource "aws_cloudtrail" "r" {
  enable_log_file_validation = true
  is_multi_region_trail      = true
  cloud_watch_logs_group_arn = "arn:x"
}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_efs_file_system unencrypted", `resource "aws_efs_file_system" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_cloudwatch_log_group no CMK", `resource "aws_cloudwatch_log_group" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_fsx_lustre_file_system no CMK", `resource "aws_fsx_lustre_file_system" "r" {}`, []string{"164.312(a)(2)(iv)"}},
		{"aws_lambda_function_url public", `resource "aws_lambda_function_url" "r" {
  authorization_type = "NONE"
}`, []string{"164.312(a)(1)"}},
		{"aws_iam_policy wildcard", `resource "aws_iam_policy" "r" {
  policy = "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}`, []string{"164.312(a)(1)"}},
		{"aws_iam_role_policy_attachment admin", `resource "aws_iam_role_policy_attachment" "r" {
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}`, []string{"164.312(a)(1)"}},
		{"aws_s3_bucket_public_access_block disabled", `resource "aws_s3_bucket_public_access_block" "r" {
  block_public_acls = false
}`, []string{"164.312(a)(1)"}},
		{"aws_s3_bucket_versioning not enabled", `resource "aws_s3_bucket_versioning" "r" {
  versioning_configuration {
    status = "Suspended"
  }
}`, []string{"164.312(c)(2)"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resources, err := ParseTerraform([]byte(c.hcl))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got := citationsByResource(ScanTerraform(resources))["r"]
			for _, w := range c.want {
				if !contains(got, w) {
					t.Errorf("%s: expected %s, got %v", c.name, w, got)
				}
			}
		})
	}
}

// cleanCloudFormation hardens every resource type the scanner knows, plus an
// audit trail; scanning it must produce no findings (the no-false-positive
// guard across all CloudFormation rules).
const cleanCloudFormation = `{
  "Resources": {
    "Bucket":   {"Type": "AWS::S3::Bucket", "Properties": {"BucketEncryption": {}, "VersioningConfiguration": {"Status": "Enabled"}}},
    "Db":       {"Type": "AWS::RDS::DBInstance", "Properties": {"StorageEncrypted": true, "PubliclyAccessible": false, "BackupRetentionPeriod": 7}},
    "Vol":      {"Type": "AWS::EC2::Volume", "Properties": {"Encrypted": true}},
    "Table":    {"Type": "AWS::DynamoDB::Table", "Properties": {"PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": true}}},
    "Search":   {"Type": "AWS::OpenSearchService::Domain", "Properties": {"EncryptionAtRestOptions": {"Enabled": true}, "NodeToNodeEncryptionOptions": {"Enabled": true}, "DomainEndpointOptions": {"EnforceHTTPS": true}}},
    "Notebook": {"Type": "AWS::SageMaker::NotebookInstance", "Properties": {"DirectInternetAccess": "Disabled"}},
    "Studio":   {"Type": "AWS::SageMaker::Domain", "Properties": {"AppNetworkAccessType": "VpcOnly", "KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Agent":    {"Type": "AWS::Bedrock::Agent", "Properties": {"CustomerEncryptionKeyArn": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Guard":    {"Type": "AWS::Bedrock::Guardrail", "Properties": {"KmsKeyArn": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Runtime":  {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": {"NetworkConfiguration": {"NetworkMode": "VPC"}}},
    "Endpoint": {"Type": "AWS::SageMaker::EndpointConfig", "Properties": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Index":    {"Type": "AWS::Kendra::Index", "Properties": {"ServerSideEncryptionConfiguration": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}}},
    "Fhir":     {"Type": "AWS::HealthLake::FHIRDatastore", "Properties": {"SseConfiguration": {}}},
    "Imaging":  {"Type": "AWS::HealthImaging::Datastore", "Properties": {"KmsKeyArn": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Seq":      {"Type": "AWS::Omics::SequenceStore", "Properties": {"SseConfig": {}}},
    "Ref":      {"Type": "AWS::Omics::ReferenceStore", "Properties": {"SseConfig": {}}},
    "Aurora":   {"Type": "AWS::RDS::DBCluster", "Properties": {"StorageEncrypted": true, "BackupRetentionPeriod": 7}},
    "Graph":    {"Type": "AWS::Neptune::DBCluster", "Properties": {"StorageEncrypted": true, "BackupRetentionPeriod": 7}},
    "Cache":    {"Type": "AWS::MemoryDB::Cluster", "Properties": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc", "TLSEnabled": true}},
    "Efs":      {"Type": "AWS::EFS::FileSystem", "Properties": {"Encrypted": true}},
    "Fsx":      {"Type": "AWS::FSx::FileSystem", "Properties": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "LogGrp":   {"Type": "AWS::Logs::LogGroup", "Properties": {"KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}},
    "Url":      {"Type": "AWS::Lambda::Url", "Properties": {"AuthType": "AWS_IAM"}},
    "Policy":   {"Type": "AWS::IAM::Policy", "Properties": {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}}},
    "Role":     {"Type": "AWS::IAM::Role", "Properties": {"ManagedPolicyArns": ["arn:aws:iam::aws:policy/ReadOnlyAccess"]}},
    "Trail":    {"Type": "AWS::CloudTrail::Trail", "Properties": {"EnableLogFileValidation": true, "IsMultiRegionTrail": true, "CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-1:111122223333:log-group:t", "KMSKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}}
  }
}`

func TestCleanCloudFormationProducesNoFindings(t *testing.T) {
	if f := scanCFN(t, cleanCloudFormation); len(f) != 0 {
		t.Errorf("expected no findings for a fully hardened template, got %v", f)
	}
}

const cleanTerraform = `
resource "aws_db_instance" "db" {
  storage_encrypted       = true
  publicly_accessible     = false
  backup_retention_period = 7
}
resource "aws_ebs_volume" "vol" {
  encrypted = true
}
resource "aws_dynamodb_table" "t" {
  name = "phi"
  point_in_time_recovery {
    enabled = true
  }
}
resource "aws_opensearch_domain" "search" {
  encrypt_at_rest {
    enabled = true
  }
  node_to_node_encryption {
    enabled = true
  }
  domain_endpoint_options {
    enforce_https = true
  }
}
resource "aws_sagemaker_notebook_instance" "nb" {
  direct_internet_access = "Disabled"
}
resource "aws_sagemaker_domain" "studio" {
  app_network_access_type = "VpcOnly"
  kms_key_id              = "arn:aws:kms:us-east-1:111122223333:key/abc"
}
resource "aws_bedrockagent_agent" "agent" {
  customer_encryption_key_arn = "arn:aws:kms:us-east-1:111122223333:key/abc"
}
resource "aws_bedrock_guardrail" "guard" {
  kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/abc"
}
resource "aws_sagemaker_endpoint_configuration" "ep" {
  kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/abc"
}
resource "aws_kendra_index" "idx" {
  server_side_encryption_configuration {
    kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/abc"
  }
}
resource "aws_rds_cluster" "aurora" {
  storage_encrypted       = true
  backup_retention_period = 7
}
resource "aws_neptune_cluster" "graph" {
  storage_encrypted       = true
  backup_retention_period = 7
}
resource "aws_memorydb_cluster" "cache" {
  kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/abc"
  tls_enabled = true
}
resource "aws_efs_file_system" "efs" {
  encrypted = true
}
resource "aws_cloudwatch_log_group" "lg" {
  kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/abc"
}
resource "aws_fsx_lustre_file_system" "fsx" {
  kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/abc"
}
resource "aws_lambda_function_url" "url" {
  authorization_type = "AWS_IAM"
}
resource "aws_iam_policy" "pol" {
  policy = "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::b/*\"}]}"
}
resource "aws_iam_role_policy_attachment" "att" {
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
resource "aws_s3_bucket_public_access_block" "pab" {
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_versioning" "ver" {
  versioning_configuration {
    status = "Enabled"
  }
}
resource "aws_cloudtrail" "trail" {
  name                       = "main"
  enable_log_file_validation = true
  is_multi_region_trail      = true
  cloud_watch_logs_group_arn = "arn:aws:logs:us-east-1:111122223333:log-group:t"
  kms_key_id                 = "arn:aws:kms:us-east-1:111122223333:key/abc"
}
`

func TestCleanTerraformProducesNoFindings(t *testing.T) {
	resources, err := ParseTerraform([]byte(cleanTerraform))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if f := ScanTerraform(resources); len(f) != 0 {
		t.Errorf("expected no findings for a fully hardened Terraform config, got %v", f)
	}
}

// templateWithGaps and terraformWithGaps back the cross-cutting tests below
// (dialect detection, determinism, the find-shape invariant).
const templateWithGaps = `{
  "Resources": {
    "RawData":  {"Type": "AWS::S3::Bucket", "Properties": {}},
    "Db":       {"Type": "AWS::RDS::DBInstance", "Properties": {"StorageEncrypted": false, "PubliclyAccessible": true}},
    "OpenSg":   {"Type": "AWS::EC2::SecurityGroup", "Properties": {"SecurityGroupIngress": [{"CidrIp": "0.0.0.0/0"}]}}
  }
}`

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

func TestScanIsDeterministic(t *testing.T) {
	if first, second := scanCFN(t, templateWithGaps), scanCFN(t, templateWithGaps); !reflect.DeepEqual(first, second) {
		t.Errorf("scan output is not deterministic:\n%v\n%v", first, second)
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

func TestParseCloudFormationError(t *testing.T) {
	if _, err := ParseCloudFormation([]byte("{not valid")); err == nil {
		t.Error("expected error for malformed template")
	}
	if _, err := ParseCloudFormation([]byte("Description: no resources here")); err == nil {
		t.Error("expected error for a template with no Resources section")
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

// The audit-trail and eligibility checks run once per template, not per
// resource, so they are tested directly rather than in the rule tables.
func TestTemplateChecks(t *testing.T) {
	// No CloudTrail anywhere -> one template-level audit finding.
	got := citationsByResource(scanCFN(t, templateWithGaps))
	if !contains(got["(template)"], "164.312(b)") {
		t.Errorf("expected a template-level audit finding, got %v", got["(template)"])
	}

	// SimpleDB is a real AWS service that is not HIPAA-eligible.
	const nonEligible = `{"Resources":{"Store":{"Type":"AWS::SimpleDB::Domain","Properties":{}},"Ok":{"Type":"AWS::S3::Bucket","Properties":{"BucketEncryption":{}}}}}`
	got = citationsByResource(scanCFN(t, nonEligible))
	if !contains(got["Store"], "164.308(b)(1)") {
		t.Errorf("SimpleDB should be flagged as not HIPAA-eligible, got %v", got["Store"])
	}
	if contains(got["Ok"], "164.308(b)(1)") {
		t.Errorf("S3 is HIPAA-eligible and must not be flagged, got %v", got["Ok"])
	}

	// AWS::CDK::Metadata is a synthetic CDK construct, not a service that holds
	// ePHI; it must never be flagged as an unrecognized service "CDK".
	const cdkMeta = `{"Resources":{"CDKMetadata":{"Type":"AWS::CDK::Metadata","Properties":{}},"Trail":{"Type":"AWS::CloudTrail::Trail"}}}`
	for _, f := range scanCFN(t, cdkMeta) {
		if f.Citation == "164.308(b)(1)" {
			t.Errorf("AWS::CDK::Metadata must not produce an eligibility finding, got %q on %q", f.Issue, f.Resource)
		}
	}

	// OpenSearch Serverless is HIPAA-eligible; its resources must not be flagged.
	const aoss = `{"Resources":{"Policy":{"Type":"AWS::OpenSearchServerless::AccessPolicy","Properties":{}},"Trail":{"Type":"AWS::CloudTrail::Trail"}}}`
	for _, f := range scanCFN(t, aoss) {
		if f.Citation == "164.308(b)(1)" {
			t.Errorf("OpenSearch Serverless is HIPAA-eligible and must not be flagged, got %q on %q", f.Issue, f.Resource)
		}
	}
}

// Services that are HIPAA-eligible but whose CloudFormation namespace differs
// from the marketing name (or were simply missing) must not be flagged.
func TestEligibleServicesNotFlagged(t *testing.T) {
	for _, resourceType := range []string{
		"AWS::AmazonMQ::Broker",                // Amazon MQ (namespace AmazonMQ, not MQ)
		"AWS::Cassandra::Table",                // Amazon Keyspaces (namespace Cassandra)
		"AWS::AppSync::GraphQLApi",             // AWS AppSync
		"AWS::Lex::Bot",                        // Amazon Lex
		"AWS::MWAA::Environment",               // Managed Workflows for Apache Airflow
		"AWS::IoT::Thing",                      // AWS IoT Core
		"AWS::KinesisAnalyticsV2::Application", // Managed Service for Apache Flink
		"AWS::ResilienceHub::App",              // AWS Resilience Hub
	} {
		cfn := `{"Resources":{"R":{"Type":"` + resourceType + `","Properties":{}},"Trail":{"Type":"AWS::CloudTrail::Trail"}}}`
		for _, f := range scanCFN(t, cfn) {
			if f.Citation == "164.308(b)(1)" {
				t.Errorf("%s is HIPAA-eligible and must not be flagged, got %q", resourceType, f.Issue)
			}
		}
	}
}

func TestEligibilityOneFindingPerService(t *testing.T) {
	const cfn = `{"Resources":{"A":{"Type":"AWS::SimpleDB::Domain"},"B":{"Type":"AWS::SimpleDB::Domain"},"Trail":{"Type":"AWS::CloudTrail::Trail"}}}`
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

// An absent BackupRetentionPeriod must not be flagged (CloudFormation defaults
// it to enabled); only an explicit 0 is a gap.
func TestAbsentBackupRetentionNotFlagged(t *testing.T) {
	const cfn = `{"Resources":{"Db":{"Type":"AWS::RDS::DBInstance","Properties":{"StorageEncrypted":true}},"Trail":{"Type":"AWS::CloudTrail::Trail"}}}`
	for _, f := range scanCFN(t, cfn) {
		if f.Citation == "164.308(a)(7)(ii)(A)" {
			t.Errorf("absent BackupRetentionPeriod should not be flagged, got %+v", f)
		}
	}
}

// MemoryDB TLS is on by default; an absent TLSEnabled must not be flagged.
func TestAbsentMemoryDBTLSNotFlagged(t *testing.T) {
	const cfn = `{"Resources":{"Cache":{"Type":"AWS::MemoryDB::Cluster","Properties":{"KmsKeyId":"arn:aws:kms:us-east-1:111122223333:key/abc"}},"Trail":{"Type":"AWS::CloudTrail::Trail"}}}`
	for _, f := range scanCFN(t, cfn) {
		if f.Citation == "164.312(e)(2)(ii)" {
			t.Errorf("absent TLSEnabled (defaults true) should not be flagged, got %+v", f)
		}
	}
}

// The account-level presence check and the per-trail log-file-validation rule
// are complementary: a trail that exists but disables validation must raise the
// resource-level 164.312(b) finding on the trail, and must NOT also raise the
// account-level "no trail" finding (a trail does exist).
func TestCloudTrailValidationComplementsPresenceCheck(t *testing.T) {
	const cfn = `{"Resources":{"Trail":{"Type":"AWS::CloudTrail::Trail","Properties":{"EnableLogFileValidation":false}}}}`
	byResource := citationsByResource(scanCFN(t, cfn))
	if !contains(byResource["Trail"], "164.312(b)") {
		t.Errorf("trail with validation off should raise a resource-level audit finding, got %v", byResource["Trail"])
	}
	if contains(byResource["(template)"], "164.312(b)") {
		t.Errorf("a trail exists, so the account-level audit finding must not fire, got %v", byResource["(template)"])
	}
}

// The three 164.312(b) CloudTrail rules share a citation, so this asserts each
// distinct audit-depth gap (validation, multi-region, CloudWatch Logs) produces
// its own finding, plus the (a)(2)(iv) KMS gap, on a bare trail.
func TestCloudTrailAuditDepthRules(t *testing.T) {
	const cfn = `{"Resources":{"Trail":{"Type":"AWS::CloudTrail::Trail","Properties":{}}}}`
	var issues []string
	for _, f := range scanCFN(t, cfn) {
		if f.Resource == "Trail" {
			issues = append(issues, f.Issue)
		}
	}
	wantSubstr := []string{"log file validation", "not multi-region", "CloudWatch Logs", "no customer-managed KMSKeyId"}
	for _, w := range wantSubstr {
		found := false
		for _, is := range issues {
			if strings.Contains(is, w) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected a CloudTrail finding mentioning %q; got %v", w, issues)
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

func TestLooksLikeTerraform(t *testing.T) {
	if !looksLikeTerraform([]byte(terraformWithGaps)) {
		t.Error("expected Terraform content to be detected")
	}
	if looksLikeTerraform([]byte(templateWithGaps)) {
		t.Error("CloudFormation JSON should not be detected as Terraform")
	}
}
