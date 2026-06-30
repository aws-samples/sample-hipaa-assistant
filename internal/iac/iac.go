// Package iac scans infrastructure-as-code for potential HIPAA Security Rule
// gaps. Findings are advisory and cited to a control; they flag candidates for
// human review, because the scanner cannot know which resources actually hold
// ePHI.
//
// CloudFormation and Terraform use different resource type names and attribute
// shapes, so detection rules are dialect-specific while the Finding model,
// control citations, and remediation are shared. Each dialect pairs a parser
// (normalizing to Resource) with its own rule set.
package iac

import (
	"encoding/json"
	"strings"
)

// Resource is a normalized IaC resource, independent of source format.
type Resource struct {
	Name       string
	Type       string
	Properties map[string]any
}

// Finding is a potential, advisory HIPAA gap tied to a control citation, with a
// concrete remediation. The remediation is guidance to apply in context, not a
// guarantee of compliance; the assistant or engineer makes the actual edit.
type Finding struct {
	Resource    string
	Type        string
	Citation    string
	Issue       string
	Remediation string
}

type rule struct {
	resourceType string
	citation     string
	remediation  string
	check        func(Resource) (issue string, flagged bool)
}

// ScanIaC detects the IaC dialect from the content and returns cited findings.
func ScanIaC(content []byte) ([]Finding, error) {
	if looksLikeTerraform(content) {
		resources, err := ParseTerraform(content)
		if err != nil {
			return nil, err
		}
		return ScanTerraform(resources), nil
	}
	resources, err := ParseCloudFormation(content)
	if err != nil {
		return nil, err
	}
	return ScanCloudFormation(resources), nil
}

// looksLikeTerraform reports whether the content has a top-level Terraform
// `resource "..."` block, which a CloudFormation (JSON/YAML) template never
// contains.
func looksLikeTerraform(content []byte) bool {
	for _, line := range strings.Split(string(content), "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "resource") {
			continue
		}
		if rest := strings.TrimSpace(t[len("resource"):]); strings.HasPrefix(rest, `"`) {
			return true
		}
	}
	return false
}

// ScanCloudFormation applies the CloudFormation rules to normalized resources.
func ScanCloudFormation(resources []Resource) []Finding {
	return scanWith(resources, cloudformationRules, auditTrailCheck("AWS::CloudTrail::Trail"), eligibilityCheck)
}

// ScanTerraform applies the Terraform rules to normalized resources.
func ScanTerraform(resources []Resource) []Finding {
	return scanWith(resources, terraformRules, auditTrailCheck("aws_cloudtrail"))
}

func scanWith(resources []Resource, rules []rule, templateChecks ...func([]Resource) []Finding) []Finding {
	var findings []Finding
	for _, r := range resources {
		for _, ru := range rules {
			if ru.resourceType != r.Type {
				continue
			}
			if issue, flagged := ru.check(r); flagged {
				findings = append(findings, Finding{r.Name, r.Type, ru.citation, issue, ru.remediation})
			}
		}
	}
	for _, check := range templateChecks {
		findings = append(findings, check(resources)...)
	}
	return findings
}

// TemplateScope marks a finding that applies to the whole template and is
// account-level (for example the audit-controls check), not a specific
// resource. The CLI deduplicates these across a multi-file scan.
const TemplateScope = "(template)"

// auditTrailCheck flags the absence of any audit trail of the given type, since
// §164.312(b) requires recording activity on systems that contain ePHI. The
// finding text is dialect-neutral (it does not name the CloudFormation or
// Terraform resource type) so that scanning a directory mixing both dialects
// deduplicates this single account-level concern to one entry rather than one
// per dialect.
func auditTrailCheck(trailType string) func([]Resource) []Finding {
	return func(resources []Resource) []Finding {
		for _, r := range resources {
			if r.Type == trailType {
				return nil
			}
		}
		return []Finding{{
			Resource:    TemplateScope,
			Citation:    "164.312(b)",
			Issue:       "No CloudTrail trail is defined; audit controls require recording and examining activity on systems that contain ePHI. CloudTrail is account-level, so it may already be configured outside this template (for example via a landing zone). Confirm one exists.",
			Remediation: "Configure an AWS CloudTrail trail (multi-region, with log-file validation) and centralize logs for retention and review.",
		}}
	}
}

// hipaaEligibleServices is the set of AWS service namespaces (the "S3" in
// "AWS::S3::Bucket") recognized as HIPAA-eligible per the AWS HIPAA Eligible
// Services Reference (catalog control 164.308(b)(1)), reconciled 2026-06-19. The
// eligibility finding is advisory, so an omission prompts a re-check, not a false
// claim of non-eligibility.
var hipaaEligibleServices = map[string]bool{
	// Storage and databases
	"S3": true, "RDS": true, "DynamoDB": true, "EFS": true, "FSx": true, "Backup": true,
	"ElastiCache": true, "Neptune": true, "DocDB": true, "Redshift": true, "MemoryDB": true,
	"Timestream": true, "QLDB": true, "Keyspaces": true, "DAX": true, "S3Outposts": true,
	// Compute and containers
	"EC2": true, "Lambda": true, "ECS": true, "EKS": true, "ECR": true, "Batch": true,
	"AutoScaling": true, "ElasticBeanstalk": true, "AppRunner": true, "ApplicationAutoScaling": true,
	// Networking and delivery
	"ElasticLoadBalancingV2": true, "ElasticLoadBalancing": true, "Route53": true, "CloudFront": true,
	"ApiGateway": true, "ApiGatewayV2": true, "GlobalAccelerator": true, "CertificateManager": true,
	// Analytics and ML/GenAI
	"EMR": true, "Glue": true, "Athena": true, "Kinesis": true, "KinesisFirehose": true,
	"OpenSearchService": true, "OpenSearchServerless": true, "Elasticsearch": true, "MSK": true, "QuickSight": true,
	"LakeFormation": true, "DataZone": true, "SageMaker": true, "Bedrock": true, "BedrockAgentCore": true,
	"Comprehend": true, "ComprehendMedical": true, "Textract": true, "Transcribe": true,
	"Translate": true, "Rekognition": true, "Kendra": true, "Personalize": true, "Polly": true,
	"Forecast": true, "Connect": true,
	// Health and life sciences
	"HealthLake": true, "HealthImaging": true, "Omics": true,
	// Security, identity, and management
	"KMS": true, "IAM": true, "SecretsManager": true, "SSM": true, "CloudTrail": true,
	"CloudWatch": true, "Logs": true, "Config": true, "GuardDuty": true, "Macie": true,
	"SecurityHub": true, "Inspector": true, "WAFv2": true, "Shield": true, "NetworkFirewall": true,
	"Organizations": true, "CloudFormation": true, "ResourceGroups": true, "ServiceCatalog": true,
	"Cognito": true,
	// Integration and messaging
	"SNS": true, "SQS": true, "StepFunctions": true, "Events": true, "Scheduler": true,
	"MQ": true, "AppFlow": true, "SES": true, "Pinpoint": true,
	// Migration and transfer
	"DMS": true, "DataSync": true, "Transfer": true, "StorageGateway": true,
	// End-user computing and developer tools
	"WorkSpaces": true, "AppStream": true, "CodeBuild": true, "CodePipeline": true,
	"CodeCommit": true, "CodeDeploy": true, "CodeArtifact": true,
	// Reconciled 2026-06-19 against the AWS HIPAA Eligible Services Reference
	// (last updated 2026-05-22). The CloudFormation namespace can differ from
	// the service's marketing name — e.g. Amazon MQ is AWS::AmazonMQ::* and
	// Amazon Keyspaces is AWS::Cassandra::* — so both forms are included.
	"Amplify": true, "AppSync": true, "AppMesh": true, "AppFabric": true,
	"Cloud9": true, "ServiceDiscovery": true, "CloudHSM": true, "Detective": true,
	"DirectoryService": true, "SSO": true, "InspectorV2": true, "RAM": true,
	"ResilienceHub": true, "FIS": true, "FMS": true, "WAF": true, "WAFRegional": true,
	"VerifiedPermissions": true, "ControlTower": true, "ResourceExplorer2": true,
	"Route53RecoveryControl": true, "Route53RecoveryReadiness": true, "Outposts": true,
	"AmazonMQ": true, "Cassandra": true, "DataBrew": true, "KinesisAnalyticsV2": true,
	"KinesisVideo": true, "CleanRooms": true, "DataExchange": true, "EntityResolution": true,
	"DevOpsGuru": true, "APS": true, "MWAA": true, "QBusiness": true, "ACMPCA": true,
	"B2BI": true, "M2": true, "PCS": true, "Lex": true, "Location": true,
	"MediaConnect": true, "MediaConvert": true, "MediaLive": true,
	"IoT": true, "IoTEvents": true, "IoTSiteWise": true, "Greengrass": true,
	"GreengrassV2": true, "Chime": true, "ChimeSDKMediaPipelines": true, "ChimeSDKVoice": true,
}

// nonServiceResourceTypes are synthetic CloudFormation/CDK constructs that do
// not provision an AWS service handling ePHI, so they are excluded from the
// service-eligibility check. Without this, AWS::CDK::Metadata (emitted on every
// CDK-synthesized template) would be flagged as an unrecognized service "CDK".
var nonServiceResourceTypes = map[string]bool{
	"AWS::CDK::Metadata": true,
}

// cfnServiceToken returns the service namespace of a CloudFormation type, for
// example "S3" from "AWS::S3::Bucket". It returns "" for types that are not in
// the "AWS::Service::Resource" form (for example custom resources).
func cfnServiceToken(resourceType string) string {
	parts := strings.Split(resourceType, "::")
	if len(parts) >= 3 && parts[0] == "AWS" {
		return parts[1]
	}
	return ""
}

// eligibilityCheck flags any AWS service the tool does not recognize as
// HIPAA-eligible, so it is confirmed against the AWS HIPAA Eligible Services
// Reference (and covered by the AWS BAA) before it touches ePHI. It emits one
// advisory finding per distinct unrecognized service. CloudFormation only: a
// Terraform resource type does not cleanly identify its AWS service.
func eligibilityCheck(resources []Resource) []Finding {
	seen := map[string]bool{}
	var findings []Finding
	for _, r := range resources {
		service := cfnServiceToken(r.Type)
		if service == "" || nonServiceResourceTypes[r.Type] || hipaaEligibleServices[service] || seen[service] {
			continue
		}
		seen[service] = true
		findings = append(findings, Finding{
			Resource:    r.Name,
			Type:        r.Type,
			Citation:    "164.308(b)(1)",
			Issue:       "Service '" + service + "' is not recognized as HIPAA-eligible; confirm it is on the AWS HIPAA Eligible Services Reference and covered by your AWS BAA before it stores, processes, or transmits ePHI.",
			Remediation: "Check the AWS HIPAA Eligible Services Reference (https://aws.amazon.com/compliance/hipaa-eligible-services-reference/). If the service is not eligible, do not use it for ePHI; choose an eligible alternative. If it is eligible, ensure your AWS Business Associate Addendum is in place.",
		})
	}
	return findings
}

var cloudformationRules = []rule{
	{
		resourceType: "AWS::S3::Bucket",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Add a BucketEncryption property using SSE-KMS (or SSE-S3). Encryption at rest is addressable: implement it, or document an equivalent measure or rationale per 164.306(d).",
		check: func(r Resource) (string, bool) {
			if _, ok := r.Properties["BucketEncryption"]; !ok {
				return "S3 bucket sets no BucketEncryption; encrypt ePHI at rest (for example SSE-KMS).", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::RDS::DBInstance",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set StorageEncrypted: true with a KMS key. Note encryption cannot be enabled in place; recreate the instance or restore from an encrypted snapshot.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["StorageEncrypted"]) {
				return "RDS instance does not set StorageEncrypted=true; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::EC2::Volume",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set Encrypted: true on the volume, and consider enabling EBS encryption by default for the account and Region.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["Encrypted"]) {
				return "EBS volume does not set Encrypted=true; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::RDS::DBInstance",
		citation:     "164.312(a)(1)",
		remediation:  "Set PubliclyAccessible: false and place the instance in private subnets, reachable only from your application tier.",
		check: func(r Resource) (string, bool) {
			if isTrue(r.Properties["PubliclyAccessible"]) {
				return "RDS instance is PubliclyAccessible; do not expose ePHI data stores to public networks.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::EC2::SecurityGroup",
		citation:     "164.312(a)(1)",
		remediation:  "Replace 0.0.0.0/0 or ::/0 ingress with specific CIDRs or source security groups, or front the workload with a private endpoint.",
		check: func(r Resource) (string, bool) {
			if cfnHasOpenIngress(r.Properties) {
				return "Security group allows ingress from 0.0.0.0/0 or ::/0; restrict network access to ePHI systems.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::CloudTrail::Trail",
		citation:     "164.312(b)",
		remediation:  "Set EnableLogFileValidation: true so CloudTrail delivers SHA-256 digest files (RSA-signed) you can use to prove audit logs were not altered or deleted after delivery.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["EnableLogFileValidation"]) {
				return "CloudTrail trail does not enable log file validation; without it you cannot prove the ePHI audit trail was not altered after delivery.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::CloudTrail::Trail",
		citation:     "164.312(b)",
		remediation:  "Set IsMultiRegionTrail: true so activity in every Region is recorded; a single-Region trail can miss ePHI access that occurs elsewhere.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["IsMultiRegionTrail"]) {
				return "CloudTrail trail is not multi-region; audit controls may miss ePHI access in other Regions.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::CloudTrail::Trail",
		citation:     "164.312(b)",
		remediation:  "Set CloudWatchLogsLogGroupArn (with CloudWatchLogsRoleArn) so the audit trail streams to CloudWatch Logs, where it can be monitored, alarmed on, and reviewed.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["CloudWatchLogsLogGroupArn"]) {
				return "CloudTrail trail is not integrated with CloudWatch Logs; review of ePHI system activity is harder without it.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::CloudTrail::Trail",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set KMSKeyId to a customer-managed KMS key so the audit log (which can itself contain ePHI references) is encrypted at rest under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["KMSKeyId"]) {
				return "CloudTrail trail sets no customer-managed KMSKeyId; log files use SSE-S3 by default. Consider a customer-managed key for the audit log.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::EFS::FileSystem",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set Encrypted: true (with a KmsKeyId) so ePHI on the file system is encrypted at rest.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["Encrypted"]) {
				return "EFS file system does not set Encrypted=true; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::FSx::FileSystem",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set KmsKeyId to a customer-managed KMS key. FSx encrypts at rest with an AWS-managed key by default; a customer-managed key gives you key control, rotation, and audit for ePHI.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["KmsKeyId"]) {
				return "FSx file system sets no customer-managed KmsKeyId; data uses an AWS-managed key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Logs::LogGroup",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set KmsKeyId to a customer-managed KMS key so log data (which can contain ePHI references) is encrypted at rest under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["KmsKeyId"]) {
				return "CloudWatch Logs log group sets no KmsKeyId; log content is not encrypted with a customer-managed key. Consider one if logs may contain ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::S3::Bucket",
		citation:     "164.312(a)(1)",
		remediation:  "Remove the public AccessControl and add a PublicAccessBlockConfiguration with all four settings true, so the bucket holding ePHI is not exposed publicly.",
		check: func(r Resource) (string, bool) {
			if cfnS3Public(r.Properties) {
				return "S3 bucket is publicly accessible (public AccessControl or a disabled public-access block); do not expose ePHI to public access.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::S3::Bucket",
		citation:     "164.312(c)(2)",
		remediation:  "Add a VersioningConfiguration with Status: Enabled so prior versions of ePHI objects are retained, helping detect and recover from improper alteration.",
		check: func(r Resource) (string, bool) {
			if !cfnNested(r.Properties, "VersioningConfiguration", "Status", func(v any) bool { return equalsFold(v, "Enabled") }) {
				return "S3 bucket does not enable versioning; versioning helps corroborate that ePHI has not been altered or destroyed without authorization.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Lambda::Url",
		citation:     "164.312(a)(1)",
		remediation:  "Set AuthType: AWS_IAM so the function URL requires authenticated, authorized callers instead of being open to the public internet.",
		check: func(r Resource) (string, bool) {
			if equalsFold(r.Properties["AuthType"], "NONE") {
				return "Lambda function URL uses AuthType NONE (public, unauthenticated); do not expose ePHI processing to anonymous callers.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::IAM::Policy",
		citation:     "164.312(a)(1)",
		remediation:  "Scope the policy to specific actions and resources. A statement allowing Action \"*\" on Resource \"*\" grants unrestricted access, violating least privilege for ePHI.",
		check: func(r Resource) (string, bool) {
			if iamWildcardAllow(r.Properties["PolicyDocument"]) {
				return "IAM policy allows Action \"*\" on Resource \"*\" (full administrative access); apply least privilege for systems handling ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::IAM::ManagedPolicy",
		citation:     "164.312(a)(1)",
		remediation:  "Scope the policy to specific actions and resources. A statement allowing Action \"*\" on Resource \"*\" grants unrestricted access, violating least privilege for ePHI.",
		check: func(r Resource) (string, bool) {
			if iamWildcardAllow(r.Properties["PolicyDocument"]) {
				return "IAM managed policy allows Action \"*\" on Resource \"*\" (full administrative access); apply least privilege for systems handling ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::IAM::Role",
		citation:     "164.312(a)(1)",
		remediation:  "Replace AdministratorAccess and Action \"*\"/Resource \"*\" grants with least-privilege policies scoped to the role's actual needs.",
		check: func(r Resource) (string, bool) {
			if cfnRoleOverPrivileged(r.Properties) {
				return "IAM role grants administrative access (AdministratorAccess or Action \"*\" on Resource \"*\"); apply least privilege for systems handling ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::RDS::DBInstance",
		citation:     "164.308(a)(7)(ii)(A)",
		remediation:  "Set BackupRetentionPeriod to a non-zero number of days (and consider AWS Backup) so retrievable copies of ePHI exist. Data backup is a Required implementation specification.",
		check: func(r Resource) (string, bool) {
			if isZeroNumber(r.Properties["BackupRetentionPeriod"]) {
				return "RDS instance sets BackupRetentionPeriod=0, disabling automated backups; maintain retrievable copies of ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::DynamoDB::Table",
		citation:     "164.308(a)(7)(ii)(A)",
		remediation:  "Enable point-in-time recovery (PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled: true), and consider AWS Backup, so retrievable copies of ePHI exist. Data backup is a Required implementation specification.",
		check: func(r Resource) (string, bool) {
			if !cfnNested(r.Properties, "PointInTimeRecoverySpecification", "PointInTimeRecoveryEnabled", isTrue) {
				return "DynamoDB table does not enable point-in-time recovery; maintain retrievable copies of ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::OpenSearchService::Domain",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set EncryptionAtRestOptions.Enabled: true (with a KMS key) so ePHI indexed in the domain is encrypted at rest.",
		check: func(r Resource) (string, bool) {
			if !cfnNested(r.Properties, "EncryptionAtRestOptions", "Enabled", isTrue) {
				return "OpenSearch domain does not enable encryption at rest; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::OpenSearchService::Domain",
		citation:     "164.312(e)(2)(ii)",
		remediation:  "Set NodeToNodeEncryptionOptions.Enabled: true so ePHI is encrypted as it moves between nodes in the cluster.",
		check: func(r Resource) (string, bool) {
			if !cfnNested(r.Properties, "NodeToNodeEncryptionOptions", "Enabled", isTrue) {
				return "OpenSearch domain does not enable node-to-node encryption; protect ePHI in transit within the cluster.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::OpenSearchService::Domain",
		citation:     "164.312(e)(2)(ii)",
		remediation:  "Set DomainEndpointOptions.EnforceHTTPS: true so all client traffic to the domain uses TLS.",
		check: func(r Resource) (string, bool) {
			if !cfnNested(r.Properties, "DomainEndpointOptions", "EnforceHTTPS", isTrue) {
				return "OpenSearch domain does not enforce HTTPS; require TLS for ePHI in transit.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::SageMaker::NotebookInstance",
		citation:     "164.312(a)(1)",
		remediation:  "Set DirectInternetAccess: Disabled and place the notebook in a VPC with private subnets so ePHI is not reachable over the public internet.",
		check: func(r Resource) (string, bool) {
			if equalsFold(r.Properties["DirectInternetAccess"], "Enabled") {
				return "SageMaker notebook instance enables DirectInternetAccess; do not expose ePHI workloads directly to the internet.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::SageMaker::Domain",
		citation:     "164.312(a)(1)",
		remediation:  "Set AppNetworkAccessType: VpcOnly so Studio traffic stays within your VPC instead of the default public internet path.",
		check: func(r Resource) (string, bool) {
			if !equalsFold(r.Properties["AppNetworkAccessType"], "VpcOnly") {
				return "SageMaker domain does not set AppNetworkAccessType=VpcOnly (defaults to public internet); keep ePHI workloads off the public internet.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::SageMaker::Domain",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set KmsKeyId to a customer-managed KMS key. The Studio EFS volume is encrypted with an AWS-managed key by default; a customer-managed key gives you key control, rotation, and audit for ePHI.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["KmsKeyId"]) {
				return "SageMaker domain sets no customer-managed KmsKeyId; ePHI on the Studio volume uses an AWS-managed key by default. Consider a customer-managed key.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Bedrock::Agent",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set CustomerEncryptionKeyArn to a customer-managed KMS key. Bedrock encrypts agent data with an AWS-owned key by default; a customer-managed key gives you key control, rotation, and audit for ePHI.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["CustomerEncryptionKeyArn"]) {
				return "Bedrock agent sets no customer-managed CustomerEncryptionKeyArn; agent data uses an AWS-owned key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Bedrock::Guardrail",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set KmsKeyArn to a customer-managed KMS key so guardrail configuration (which may encode ePHI handling such as PII filters) is encrypted under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["KmsKeyArn"]) {
				return "Bedrock guardrail sets no customer-managed KmsKeyArn; consider a customer-managed key for guardrail configuration related to ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::BedrockAgentCore::Runtime",
		citation:     "164.312(a)(1)",
		remediation:  "Set NetworkConfiguration.NetworkMode: VPC (with a VPC config) so the agent runtime is reachable only within your VPC, not the public internet.",
		check: func(r Resource) (string, bool) {
			if net, ok := r.Properties["NetworkConfiguration"].(map[string]any); ok && equalsFold(net["NetworkMode"], "PUBLIC") {
				return "Bedrock AgentCore runtime uses NetworkMode PUBLIC; for ePHI prefer a VPC network mode so the runtime is not on the public internet.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::SageMaker::EndpointConfig",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set KmsKeyId to a customer-managed KMS key so the storage volume attached to the endpoint's inference instances encrypts ePHI under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["KmsKeyId"]) {
				return "SageMaker endpoint config sets no customer-managed KmsKeyId; the inference instance volume uses an AWS-managed key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Kendra::Index",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set ServerSideEncryptionConfiguration.KmsKeyId to a customer-managed KMS key so the index (which holds ingested document content) encrypts ePHI under a key you control.",
		check: func(r Resource) (string, bool) {
			if !cfnNested(r.Properties, "ServerSideEncryptionConfiguration", "KmsKeyId", hasString) {
				return "Kendra index sets no customer-managed KmsKeyId; indexed content uses an AWS-owned key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::HealthLake::FHIRDatastore",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set SseConfiguration with a KmsEncryptionConfig CmkType of CUSTOMER_MANAGED_KMS_KEY so FHIR ePHI is encrypted under a key you control.",
		check: func(r Resource) (string, bool) {
			if _, ok := r.Properties["SseConfiguration"]; !ok {
				return "HealthLake FHIR datastore sets no SseConfiguration; FHIR ePHI is encrypted with an AWS-owned key by default. Consider a customer-managed key.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::HealthImaging::Datastore",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set KmsKeyArn to a customer-managed KMS key so medical imaging (DICOM) ePHI is encrypted under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["KmsKeyArn"]) {
				return "HealthImaging datastore sets no customer-managed KmsKeyArn; imaging ePHI uses an AWS-owned key by default. Consider a customer-managed key.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Omics::SequenceStore",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set SseConfig with a customer-managed KMS key so genomic sequence data is encrypted under a key you control.",
		check: func(r Resource) (string, bool) {
			if _, ok := r.Properties["SseConfig"]; !ok {
				return "HealthOmics sequence store sets no SseConfig; genomic data is encrypted with an AWS-owned key by default. Consider a customer-managed key.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::RDS::DBCluster",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set StorageEncrypted: true with a KMS key. For Aurora, encryption must be set at creation; recreate the cluster or restore from an encrypted snapshot.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["StorageEncrypted"]) {
				return "Aurora/RDS DB cluster does not set StorageEncrypted=true; encrypt ePHI at rest (also applies to a cluster used as a vector store).", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::RDS::DBCluster",
		citation:     "164.308(a)(7)(ii)(A)",
		remediation:  "Set BackupRetentionPeriod to a non-zero number of days (and consider AWS Backup) so retrievable copies of ePHI exist. Data backup is a Required implementation specification.",
		check: func(r Resource) (string, bool) {
			if isZeroNumber(r.Properties["BackupRetentionPeriod"]) {
				return "Aurora/RDS DB cluster sets BackupRetentionPeriod=0, disabling automated backups; maintain retrievable copies of ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Neptune::DBCluster",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set StorageEncrypted: true with a KMS key so graph data (for example a GraphRAG knowledge graph) is encrypted at rest.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["StorageEncrypted"]) {
				return "Neptune DB cluster does not set StorageEncrypted=true; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Neptune::DBCluster",
		citation:     "164.308(a)(7)(ii)(A)",
		remediation:  "Set BackupRetentionPeriod to a non-zero number of days (and consider AWS Backup) so retrievable copies of ePHI exist. Data backup is a Required implementation specification.",
		check: func(r Resource) (string, bool) {
			if isZeroNumber(r.Properties["BackupRetentionPeriod"]) {
				return "Neptune DB cluster sets BackupRetentionPeriod=0, disabling automated backups; maintain retrievable copies of ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::MemoryDB::Cluster",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set KmsKeyId to a customer-managed KMS key. MemoryDB encrypts at rest with an AWS-owned key by default; a customer-managed key gives you key control, rotation, and audit for ePHI in this vector/cache store.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["KmsKeyId"]) {
				return "MemoryDB cluster sets no customer-managed KmsKeyId; data uses an AWS-owned key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::MemoryDB::Cluster",
		citation:     "164.312(e)(2)(ii)",
		remediation:  "Remove TLSEnabled: false (TLS is on by default) so ePHI is encrypted in transit to and within the cluster.",
		check: func(r Resource) (string, bool) {
			if v, ok := r.Properties["TLSEnabled"]; ok && !isTrue(v) {
				return "MemoryDB cluster sets TLSEnabled=false, disabling in-transit encryption; require TLS for ePHI in transit.", true
			}
			return "", false
		},
	},
	{
		resourceType: "AWS::Omics::ReferenceStore",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set SseConfig with a customer-managed KMS key so reference genome data is encrypted under a key you control.",
		check: func(r Resource) (string, bool) {
			if _, ok := r.Properties["SseConfig"]; !ok {
				return "HealthOmics reference store sets no SseConfig; data is encrypted with an AWS-owned key by default. Consider a customer-managed key.", true
			}
			return "", false
		},
	},
}

var terraformRules = []rule{
	{
		resourceType: "aws_db_instance",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set storage_encrypted = true (with kms_key_id). Encryption at rest is addressable: implement it, or document an equivalent measure or rationale per 164.306(d).",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["storage_encrypted"]) {
				return "aws_db_instance does not set storage_encrypted = true; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_ebs_volume",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set encrypted = true on the volume, and consider enabling EBS encryption by default for the account and Region.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["encrypted"]) {
				return "aws_ebs_volume does not set encrypted = true; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_db_instance",
		citation:     "164.312(a)(1)",
		remediation:  "Set publicly_accessible = false and place the instance in private subnets, reachable only from your application tier.",
		check: func(r Resource) (string, bool) {
			if isTrue(r.Properties["publicly_accessible"]) {
				return "aws_db_instance sets publicly_accessible = true; do not expose ePHI data stores to public networks.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_security_group",
		citation:     "164.312(a)(1)",
		remediation:  "Restrict ingress cidr_blocks to specific ranges or source security groups, or front the workload with a private endpoint.",
		check: func(r Resource) (string, bool) {
			if terraformHasOpenIngress(r.Properties) {
				return "aws_security_group allows ingress from 0.0.0.0/0 or ::/0; restrict network access to ePHI systems.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_cloudtrail",
		citation:     "164.312(b)",
		remediation:  "Set enable_log_file_validation = true so CloudTrail delivers SHA-256 digest files (RSA-signed) you can use to prove audit logs were not altered or deleted after delivery.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["enable_log_file_validation"]) {
				return "aws_cloudtrail does not enable log file validation; without it you cannot prove the ePHI audit trail was not altered after delivery.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_cloudtrail",
		citation:     "164.312(b)",
		remediation:  "Set is_multi_region_trail = true so activity in every Region is recorded; a single-Region trail can miss ePHI access that occurs elsewhere.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["is_multi_region_trail"]) {
				return "aws_cloudtrail is not multi-region; audit controls may miss ePHI access in other Regions.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_cloudtrail",
		citation:     "164.312(b)",
		remediation:  "Set cloud_watch_logs_group_arn (with cloud_watch_logs_role_arn) so the audit trail streams to CloudWatch Logs, where it can be monitored, alarmed on, and reviewed.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["cloud_watch_logs_group_arn"]) {
				return "aws_cloudtrail is not integrated with CloudWatch Logs; review of ePHI system activity is harder without it.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_cloudtrail",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_id to a customer-managed KMS key so the audit log (which can itself contain ePHI references) is encrypted at rest under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["kms_key_id"]) {
				return "aws_cloudtrail sets no customer-managed kms_key_id; log files use SSE-S3 by default. Consider a customer-managed key for the audit log.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_efs_file_system",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set encrypted = true (with a kms_key_id) so ePHI on the file system is encrypted at rest.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["encrypted"]) {
				return "aws_efs_file_system does not set encrypted = true; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_cloudwatch_log_group",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_id to a customer-managed KMS key so log data (which can contain ePHI references) is encrypted at rest under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["kms_key_id"]) {
				return "aws_cloudwatch_log_group sets no kms_key_id; log content is not encrypted with a customer-managed key. Consider one if logs may contain ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_lambda_function_url",
		citation:     "164.312(a)(1)",
		remediation:  "Set authorization_type = \"AWS_IAM\" so the function URL requires authenticated, authorized callers instead of being open to the public internet.",
		check: func(r Resource) (string, bool) {
			if equalsFold(r.Properties["authorization_type"], "NONE") {
				return "aws_lambda_function_url uses authorization_type NONE (public, unauthenticated); do not expose ePHI processing to anonymous callers.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_iam_policy",
		citation:     "164.312(a)(1)",
		remediation:  "Scope the policy to specific actions and resources. A statement allowing Action \"*\" on Resource \"*\" grants unrestricted access, violating least privilege for ePHI.",
		check: func(r Resource) (string, bool) {
			if iamWildcardAllowJSON(r.Properties["policy"]) {
				return "aws_iam_policy allows Action \"*\" on Resource \"*\" (full administrative access); apply least privilege for systems handling ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_iam_role_policy",
		citation:     "164.312(a)(1)",
		remediation:  "Scope the policy to specific actions and resources. A statement allowing Action \"*\" on Resource \"*\" grants unrestricted access, violating least privilege for ePHI.",
		check: func(r Resource) (string, bool) {
			if iamWildcardAllowJSON(r.Properties["policy"]) {
				return "aws_iam_role_policy allows Action \"*\" on Resource \"*\" (full administrative access); apply least privilege for systems handling ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_iam_role_policy_attachment",
		citation:     "164.312(a)(1)",
		remediation:  "Attach a least-privilege policy instead of AdministratorAccess for any role that touches ePHI.",
		check: func(r Resource) (string, bool) {
			if arn, ok := r.Properties["policy_arn"].(string); ok && strings.HasSuffix(arn, "/AdministratorAccess") {
				return "aws_iam_role_policy_attachment attaches AdministratorAccess (full administrative access); apply least privilege for systems handling ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_s3_bucket_public_access_block",
		citation:     "164.312(a)(1)",
		remediation:  "Set block_public_acls, ignore_public_acls, block_public_policy, and restrict_public_buckets all to true so the bucket holding ePHI is not exposed publicly.",
		check: func(r Resource) (string, bool) {
			for _, k := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
				if v, ok := r.Properties[k]; ok && !isTrue(v) {
					return "aws_s3_bucket_public_access_block disables a public-access protection; do not expose ePHI to public access.", true
				}
			}
			return "", false
		},
	},
	{
		resourceType: "aws_s3_bucket_versioning",
		citation:     "164.312(c)(2)",
		remediation:  "Set versioning_configuration { status = \"Enabled\" } so prior versions of ePHI objects are retained, helping detect and recover from improper alteration.",
		check: func(r Resource) (string, bool) {
			if !terraformNested(r.Properties, "versioning_configuration", "status", func(v any) bool { return equalsFold(v, "Enabled") }) {
				return "aws_s3_bucket_versioning does not set status = \"Enabled\"; versioning helps corroborate that ePHI has not been altered or destroyed without authorization.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_fsx_lustre_file_system",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_id to a customer-managed KMS key so ePHI on the file system is encrypted under a key you control.",
		check:        fsxKMSCheck,
	},
	{
		resourceType: "aws_fsx_windows_file_system",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_id to a customer-managed KMS key so ePHI on the file system is encrypted under a key you control.",
		check:        fsxKMSCheck,
	},
	{
		resourceType: "aws_fsx_ontap_file_system",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_id to a customer-managed KMS key so ePHI on the file system is encrypted under a key you control.",
		check:        fsxKMSCheck,
	},
	{
		resourceType: "aws_fsx_openzfs_file_system",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_id to a customer-managed KMS key so ePHI on the file system is encrypted under a key you control.",
		check:        fsxKMSCheck,
	},
	{
		resourceType: "aws_db_instance",
		citation:     "164.308(a)(7)(ii)(A)",
		remediation:  "Set backup_retention_period to a non-zero number of days (and consider AWS Backup) so retrievable copies of ePHI exist. Data backup is a Required implementation specification.",
		check: func(r Resource) (string, bool) {
			if isZeroNumber(r.Properties["backup_retention_period"]) {
				return "aws_db_instance sets backup_retention_period = 0, disabling automated backups; maintain retrievable copies of ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_dynamodb_table",
		citation:     "164.308(a)(7)(ii)(A)",
		remediation:  "Add a point_in_time_recovery block with enabled = true (and consider AWS Backup) so retrievable copies of ePHI exist. Data backup is a Required implementation specification.",
		check: func(r Resource) (string, bool) {
			if !terraformNested(r.Properties, "point_in_time_recovery", "enabled", isTrue) {
				return "aws_dynamodb_table does not enable point_in_time_recovery; maintain retrievable copies of ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_opensearch_domain",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Add an encrypt_at_rest block with enabled = true (and a kms_key_id) so ePHI indexed in the domain is encrypted at rest.",
		check: func(r Resource) (string, bool) {
			if !terraformNested(r.Properties, "encrypt_at_rest", "enabled", isTrue) {
				return "aws_opensearch_domain does not enable encrypt_at_rest; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_opensearch_domain",
		citation:     "164.312(e)(2)(ii)",
		remediation:  "Add a node_to_node_encryption block with enabled = true so ePHI is encrypted as it moves between nodes in the cluster.",
		check: func(r Resource) (string, bool) {
			if !terraformNested(r.Properties, "node_to_node_encryption", "enabled", isTrue) {
				return "aws_opensearch_domain does not enable node_to_node_encryption; protect ePHI in transit within the cluster.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_opensearch_domain",
		citation:     "164.312(e)(2)(ii)",
		remediation:  "Set domain_endpoint_options { enforce_https = true } so all client traffic to the domain uses TLS.",
		check: func(r Resource) (string, bool) {
			if !terraformNested(r.Properties, "domain_endpoint_options", "enforce_https", isTrue) {
				return "aws_opensearch_domain does not enforce HTTPS; require TLS for ePHI in transit.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_sagemaker_notebook_instance",
		citation:     "164.312(a)(1)",
		remediation:  "Set direct_internet_access = \"Disabled\" and place the notebook in a VPC with private subnets so ePHI is not reachable over the public internet.",
		check: func(r Resource) (string, bool) {
			if equalsFold(r.Properties["direct_internet_access"], "Enabled") {
				return "aws_sagemaker_notebook_instance enables direct_internet_access; do not expose ePHI workloads directly to the internet.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_sagemaker_domain",
		citation:     "164.312(a)(1)",
		remediation:  "Set app_network_access_type = \"VpcOnly\" so Studio traffic stays within your VPC instead of the default public internet path.",
		check: func(r Resource) (string, bool) {
			if !equalsFold(r.Properties["app_network_access_type"], "VpcOnly") {
				return "aws_sagemaker_domain does not set app_network_access_type = \"VpcOnly\" (defaults to public internet); keep ePHI workloads off the public internet.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_sagemaker_domain",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_id to a customer-managed KMS key. The Studio EFS volume is encrypted with an AWS-managed key by default; a customer-managed key gives you key control, rotation, and audit for ePHI.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["kms_key_id"]) {
				return "aws_sagemaker_domain sets no customer-managed kms_key_id; ePHI on the Studio volume uses an AWS-managed key by default. Consider a customer-managed key.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_bedrockagent_agent",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set customer_encryption_key_arn to a customer-managed KMS key. Bedrock encrypts agent data with an AWS-owned key by default; a customer-managed key gives you key control, rotation, and audit for ePHI.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["customer_encryption_key_arn"]) {
				return "aws_bedrockagent_agent sets no customer-managed customer_encryption_key_arn; agent data uses an AWS-owned key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_bedrock_guardrail",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_arn to a customer-managed KMS key so guardrail configuration (which may encode ePHI handling such as PII filters) is encrypted under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["kms_key_arn"]) {
				return "aws_bedrock_guardrail sets no customer-managed kms_key_arn; consider a customer-managed key for guardrail configuration related to ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_sagemaker_endpoint_configuration",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_arn to a customer-managed KMS key so the storage volume attached to the endpoint's inference instances encrypts ePHI under a key you control.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["kms_key_arn"]) {
				return "aws_sagemaker_endpoint_configuration sets no customer-managed kms_key_arn; the inference instance volume uses an AWS-managed key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_kendra_index",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Add a server_side_encryption_configuration block with kms_key_id set to a customer-managed KMS key so indexed document content encrypts ePHI under a key you control.",
		check: func(r Resource) (string, bool) {
			if !terraformNested(r.Properties, "server_side_encryption_configuration", "kms_key_id", hasString) {
				return "aws_kendra_index sets no customer-managed kms_key_id; indexed content uses an AWS-owned key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_rds_cluster",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set storage_encrypted = true with a kms_key_id. For Aurora, encryption must be set at creation; recreate the cluster or restore from an encrypted snapshot.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["storage_encrypted"]) {
				return "aws_rds_cluster does not set storage_encrypted = true; encrypt ePHI at rest (also applies to a cluster used as a vector store).", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_rds_cluster",
		citation:     "164.308(a)(7)(ii)(A)",
		remediation:  "Set backup_retention_period to a non-zero number of days (and consider AWS Backup) so retrievable copies of ePHI exist. Data backup is a Required implementation specification.",
		check: func(r Resource) (string, bool) {
			if isZeroNumber(r.Properties["backup_retention_period"]) {
				return "aws_rds_cluster sets backup_retention_period = 0, disabling automated backups; maintain retrievable copies of ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_neptune_cluster",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set storage_encrypted = true with a kms_key_arn so graph data (for example a GraphRAG knowledge graph) is encrypted at rest.",
		check: func(r Resource) (string, bool) {
			if !isTrue(r.Properties["storage_encrypted"]) {
				return "aws_neptune_cluster does not set storage_encrypted = true; encrypt ePHI at rest.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_neptune_cluster",
		citation:     "164.308(a)(7)(ii)(A)",
		remediation:  "Set backup_retention_period to a non-zero number of days (and consider AWS Backup) so retrievable copies of ePHI exist. Data backup is a Required implementation specification.",
		check: func(r Resource) (string, bool) {
			if isZeroNumber(r.Properties["backup_retention_period"]) {
				return "aws_neptune_cluster sets backup_retention_period = 0, disabling automated backups; maintain retrievable copies of ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_memorydb_cluster",
		citation:     "164.312(a)(2)(iv)",
		remediation:  "Set kms_key_arn to a customer-managed KMS key. MemoryDB encrypts at rest with an AWS-owned key by default; a customer-managed key gives you key control, rotation, and audit for ePHI.",
		check: func(r Resource) (string, bool) {
			if !hasString(r.Properties["kms_key_arn"]) {
				return "aws_memorydb_cluster sets no customer-managed kms_key_arn; data uses an AWS-owned key by default. Consider a customer-managed key for ePHI.", true
			}
			return "", false
		},
	},
	{
		resourceType: "aws_memorydb_cluster",
		citation:     "164.312(e)(2)(ii)",
		remediation:  "Remove tls_enabled = false (TLS is on by default) so ePHI is encrypted in transit to and within the cluster.",
		check: func(r Resource) (string, bool) {
			if v, ok := r.Properties["tls_enabled"]; ok && !isTrue(v) {
				return "aws_memorydb_cluster sets tls_enabled = false, disabling in-transit encryption; require TLS for ePHI in transit.", true
			}
			return "", false
		},
	},
}

// isTrue treats both a real boolean and the string "true" as true, since IaC
// formats serialize booleans inconsistently.
func isTrue(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true")
	}
	return false
}

// isZeroNumber reports whether v is an explicit numeric zero, across the ways
// IaC parsers represent numbers (CloudFormation scalars arrive as strings;
// Terraform numbers arrive as float64). An absent value is not zero, so backup
// rules fire only on an explicit retention of 0, never on omission.
func isZeroNumber(v any) bool {
	switch t := v.(type) {
	case int:
		return t == 0
	case int64:
		return t == 0
	case float64:
		return t == 0
	case string:
		return strings.TrimSpace(t) == "0"
	}
	return false
}

// cfnNested reports whether a CloudFormation nested object property satisfies
// pred — isTrue for a boolean flag (for example EncryptionAtRestOptions.Enabled)
// or hasString for a field (for example ServerSideEncryptionConfiguration.KmsKeyId).
// A missing object counts as false, matching the AWS defaults for these options.
func cfnNested(properties map[string]any, object, key string, pred func(any) bool) bool {
	m, ok := properties[object].(map[string]any)
	return ok && pred(m[key])
}

// terraformNested reports whether any Terraform nested block of the given type
// has an attribute satisfying pred — isTrue for a flag (for example
// encrypt_at_rest { enabled = true }) or hasString for an attribute (for example
// server_side_encryption_configuration { kms_key_id = "..." }). Blocks of the
// same type accumulate into a slice, so any matching block satisfies it.
func terraformNested(properties map[string]any, block, attr string, pred func(any) bool) bool {
	blocks, ok := properties[block].([]any)
	if !ok {
		return false
	}
	for _, entry := range blocks {
		if m, ok := entry.(map[string]any); ok && pred(m[attr]) {
			return true
		}
	}
	return false
}

// equalsFold reports whether v is a string equal (case-insensitively) to want.
func equalsFold(v any, want string) bool {
	s, ok := v.(string)
	return ok && strings.EqualFold(s, want)
}

// hasString reports whether v is a non-empty string, used to detect whether an
// optional property (for example a customer-managed KMS key ARN) was set.
func hasString(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != ""
}

func cfnHasOpenIngress(properties map[string]any) bool {
	ingress, ok := properties["SecurityGroupIngress"].([]any)
	if !ok {
		return false
	}
	for _, entry := range ingress {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if cidr, _ := m["CidrIp"].(string); cidr == "0.0.0.0/0" {
			return true
		}
		if cidr, _ := m["CidrIpv6"].(string); cidr == "::/0" {
			return true
		}
	}
	return false
}

func terraformHasOpenIngress(properties map[string]any) bool {
	blocks, ok := properties["ingress"].([]any)
	if !ok {
		return false
	}
	for _, entry := range blocks {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if cidrListContains(m["cidr_blocks"], "0.0.0.0/0") || cidrListContains(m["ipv6_cidr_blocks"], "::/0") {
			return true
		}
	}
	return false
}

func cidrListContains(v any, target string) bool {
	list, ok := v.([]any)
	if !ok {
		return false
	}
	for _, entry := range list {
		if cidr, _ := entry.(string); cidr == target {
			return true
		}
	}
	return false
}

// fsxKMSCheck flags an FSx file system that sets no customer-managed kms_key_id.
// Shared across the FSx Terraform resource types (Lustre, Windows, ONTAP,
// OpenZFS), which differ in name but share the same encryption attribute.
func fsxKMSCheck(r Resource) (string, bool) {
	if !hasString(r.Properties["kms_key_id"]) {
		return "FSx file system sets no customer-managed kms_key_id; data uses an AWS-managed key by default. Consider a customer-managed key for ePHI.", true
	}
	return "", false
}

// publicACLs are the canned S3 ACLs that grant access beyond the bucket owner.
// AuthenticatedRead grants to any authenticated AWS principal (any account), so
// it is treated as public for ePHI purposes.
var publicACLs = map[string]bool{
	"publicread": true, "publicreadwrite": true, "authenticatedread": true,
}

// cfnS3Public reports whether a CloudFormation S3 bucket is exposed publicly by
// an explicit signal: a public canned AccessControl, or a
// PublicAccessBlockConfiguration that turns off one of its four protections.
// Absence of a public-access block is NOT treated as public, since account-level
// Block Public Access may apply; only an explicit opt-out is flagged, keeping
// false positives low.
func cfnS3Public(properties map[string]any) bool {
	if acl, ok := properties["AccessControl"].(string); ok && publicACLs[strings.ToLower(strings.ReplaceAll(acl, " ", ""))] {
		return true
	}
	if pab, ok := properties["PublicAccessBlockConfiguration"].(map[string]any); ok {
		for _, k := range []string{"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"} {
			if v, set := pab[k]; set && !isTrue(v) {
				return true
			}
		}
	}
	return false
}

// iamValueHasStar reports whether an IAM Action/Resource value is, or contains,
// the bare "*" wildcard. The value may be a single string or a list.
func iamValueHasStar(v any) bool {
	switch t := v.(type) {
	case string:
		return t == "*"
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && s == "*" {
				return true
			}
		}
	}
	return false
}

// iamWildcardAllow reports whether an IAM policy document has an Allow statement
// granting Action "*" on Resource "*" (full administrative access). The
// Statement field may be a single object or an array. Only the both-wildcards
// case is flagged, the textbook over-privileged grant, so a scoped wildcard
// (for example Action "s3:*" or a specific Resource) does not raise noise.
func iamWildcardAllow(document any) bool {
	doc, ok := document.(map[string]any)
	if !ok {
		return false
	}
	var statements []any
	switch s := doc["Statement"].(type) {
	case []any:
		statements = s
	case map[string]any:
		statements = []any{s}
	default:
		return false
	}
	for _, entry := range statements {
		stmt, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if effect, _ := stmt["Effect"].(string); !strings.EqualFold(effect, "Allow") {
			continue
		}
		if iamValueHasStar(stmt["Action"]) && iamValueHasStar(stmt["Resource"]) {
			return true
		}
	}
	return false
}

// iamWildcardAllowJSON applies iamWildcardAllow to a policy carried as a JSON
// string (the Terraform `policy` attribute). A non-string or unparseable value
// yields no finding, so only a literal, parseable over-privileged policy flags.
func iamWildcardAllowJSON(v any) bool {
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return false
	}
	var doc map[string]any
	if json.Unmarshal([]byte(s), &doc) != nil {
		return false
	}
	return iamWildcardAllow(doc)
}

// cfnRoleOverPrivileged reports whether a CloudFormation IAM role grants
// administrative access: an attached AdministratorAccess managed policy, or an
// inline policy whose document allows Action "*" on Resource "*".
func cfnRoleOverPrivileged(properties map[string]any) bool {
	if arns, ok := properties["ManagedPolicyArns"].([]any); ok {
		for _, a := range arns {
			if arn, ok := a.(string); ok && strings.HasSuffix(arn, "/AdministratorAccess") {
				return true
			}
		}
	}
	if policies, ok := properties["Policies"].([]any); ok {
		for _, p := range policies {
			if policy, ok := p.(map[string]any); ok && iamWildcardAllow(policy["PolicyDocument"]) {
				return true
			}
		}
	}
	return false
}
