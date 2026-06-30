// Package catalog maps HIPAA Security Rule standards and implementation
// specifications to the AWS services that commonly implement them.
//
// The catalog is an interpretation layer, not the regulation. Verbatim
// regulation text always comes live from the cfr package. Each control records
// its citation and the designation (Standard, Required, or Addressable) exactly
// as the regulation states it; a test cross-checks every designation against
// the verbatim CFR text so a mislabeling fails the build. AWS mappings and
// guidance are attributed to their authoritative sources and never presented
// as the regulation itself.
package catalog

import (
	"fmt"
	"strings"
)

// Designation is how the Security Rule classifies a control.
type Designation string

const (
	Standard    Designation = "Standard"
	Required    Designation = "Required"
	Addressable Designation = "Addressable"
)

// Source is an authoritative reference for an interpretation or AWS mapping.
type Source struct {
	Name string
	URL  string
}

// Control maps one Security Rule standard or implementation specification to
// the AWS services and practices that implement it.
type Control struct {
	Citation    string      // e.g. "164.312(a)(2)(iv)"
	Section     string      // CFR section for live text retrieval, e.g. "164.312"
	Label       string      // the title exactly as the regulation states it
	Designation Designation // exactly as the regulation states it
	Topics      []string    // retrieval keywords and synonyms
	AWSServices []string    // AWS services commonly used to implement the control
	Guidance    string      // attributed plain-language mapping (not the regulation)
	Sources     []Source
}

var (
	nist80066 = Source{
		Name: "NIST SP 800-66 Rev. 2, Implementing the HIPAA Security Rule",
		URL:  "https://csrc.nist.gov/pubs/sp/800/66/r2/final",
	}
	awsHipaaCompliance = Source{
		Name: "AWS HIPAA Compliance",
		URL:  "https://aws.amazon.com/compliance/hipaa-compliance/",
	}
	awsHipaaEligible = Source{
		Name: "AWS HIPAA Eligible Services Reference",
		URL:  "https://aws.amazon.com/compliance/hipaa-eligible-services-reference/",
	}
	// awsConfigHipaaPack is AWS's own mapping of HIPAA controls to AWS resource
	// checks. It lets a reader verify that this tool's control-to-AWS mapping
	// agrees with AWS guidance, and it is the live, continuous companion to this
	// tool's pre-deploy scanning.
	awsConfigHipaaPack = Source{
		Name: "AWS Config: Operational Best Practices for HIPAA Security",
		URL:  "https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa_security.html",
	}
	// awsHipaaGenAIArchitecture is AWS's reference architecture for HIPAA-ready
	// generative AI on AWS. It maps the controls relevant to a clinical GenAI
	// workload (Bedrock, Bedrock Guardrails, AgentCore, HealthLake, Knowledge
	// Bases) to specific Security Rule citations, so it is the authoritative
	// companion for this tool's AI/ML control mappings.
	awsHipaaGenAIArchitecture = Source{
		Name: "AWS for Industries: Building a HIPAA-ready generative AI architecture for healthcare on AWS",
		URL:  "https://aws.amazon.com/blogs/industries/building-a-hipaa-ready-generative-ai-architecture-for-healthcare-on-aws/",
	}
)

// Controls returns the curated catalog. Current scope: the parts of the HIPAA
// Security Rule that are verifiable from, or directly actionable on, AWS:
// 45 CFR 164.312 (Technical Safeguards) in full; the 164.308(a)(7) contingency
// plan (the data backup plan is scanned in IaC; disaster recovery, emergency
// mode, testing, and criticality analysis are provided as cited guidance); and
// 164.308(b)(1) business associate contracts (the service-eligibility check).
func Controls() []Control {
	all := make([]Control, 0, len(technicalSafeguards)+len(administrativeSafeguards))
	all = append(all, technicalSafeguards...)
	all = append(all, administrativeSafeguards...)
	return all
}

// ByCitation returns the control with the given citation (e.g. "164.312(b)").
func ByCitation(citation string) (Control, bool) {
	for _, c := range Controls() {
		if c.Citation == citation {
			return c, true
		}
	}
	return Control{}, false
}

// FormatSources renders attributed sources as "Name (URL); Name (URL)" for
// inclusion in tool output and reports.
func FormatSources(sources []Source) string {
	parts := make([]string, len(sources))
	for i, s := range sources {
		parts[i] = fmt.Sprintf("%s (%s)", s.Name, s.URL)
	}
	return strings.Join(parts, "; ")
}

// Disclaimer is the canonical "guidance, not legal advice" notice. Every
// surface (CLI scan, MCP tools, reports) uses it so the legal wording can never
// diverge between them.
const Disclaimer = "Guidance only. This is not legal advice and does not guarantee HIPAA compliance."

// BAAReminder is a standing reminder, cited to 164.308(b)(1), that AWS may
// handle ePHI only under an accepted AWS Business Associate Addendum. The tool
// holds no credentials and cannot verify acceptance, so it prompts the user to
// confirm on each run rather than asserting the BAA is (or is not) in place.
const BAAReminder = "Reminder [164.308(b)(1)]: AWS may store, process, or transmit ePHI only under an " +
	"accepted AWS Business Associate Addendum (BAA). Confirm your BAA is in place in AWS Artifact; " +
	"hipaa-assistant cannot verify this for you."

var technicalSafeguards = []Control{
	{
		Citation:    "164.312(a)(1)",
		Section:     "164.312",
		Label:       "Access control",
		Designation: Standard,
		Topics:      []string{"access control", "authorization", "permissions", "least privilege", "rbac"},
		AWSServices: []string{"AWS IAM", "AWS IAM Identity Center", "Amazon S3 Block Public Access", "VPC security groups"},
		Guidance:    "Allow access to ePHI only for authorized identities. On AWS, implement least-privilege IAM roles and policies, manage workforce access with IAM Identity Center, and restrict network and resource exposure.",
		Sources:     []Source{nist80066, awsHipaaCompliance, awsConfigHipaaPack, awsHipaaGenAIArchitecture},
	},
	{
		Citation:    "164.312(a)(2)(i)",
		Section:     "164.312",
		Label:       "Unique user identification",
		Designation: Required,
		Topics:      []string{"unique user identification", "user identity", "shared account", "named identity"},
		AWSServices: []string{"AWS IAM", "AWS IAM Identity Center", "AWS CloudTrail"},
		Guidance:    "Assign a unique identity to every user and workload. Avoid shared or root credentials, federate workforce identities through IAM Identity Center, and rely on CloudTrail to attribute actions to a specific identity.",
		Sources:     []Source{nist80066, awsHipaaCompliance},
	},
	{
		Citation:    "164.312(a)(2)(ii)",
		Section:     "164.312",
		Label:       "Emergency access procedure",
		Designation: Required,
		Topics:      []string{"emergency access", "break glass", "break-glass", "contingency access"},
		AWSServices: []string{"AWS IAM", "AWS Secrets Manager", "AWS Organizations"},
		Guidance:    "Establish an auditable break-glass procedure to obtain ePHI during an emergency, for example a tightly scoped, monitored IAM role whose use raises an alert.",
		Sources:     []Source{nist80066},
	},
	{
		Citation:    "164.312(a)(2)(iii)",
		Section:     "164.312",
		Label:       "Automatic logoff",
		Designation: Addressable,
		Topics:      []string{"automatic logoff", "auto logout", "session timeout", "idle", "inactivity"},
		AWSServices: []string{"AWS IAM", "AWS Management Console", "AWS IAM Identity Center"},
		Guidance:    "Terminate sessions after a period of inactivity. Configure short IAM and STS session durations, AWS Management Console session timeouts, IAM Identity Center session limits, and application-level idle-session termination.",
		Sources:     []Source{nist80066},
	},
	{
		Citation:    "164.312(a)(2)(iv)",
		Section:     "164.312",
		Label:       "Encryption and decryption",
		Designation: Addressable,
		Topics:      []string{"encryption", "encrypt", "at rest", "data at rest", "storage encryption", "kms"},
		AWSServices: []string{"AWS KMS", "Amazon S3 default encryption", "Amazon EBS encryption", "Amazon RDS encryption", "Amazon DynamoDB encryption"},
		Guidance:    "Encrypt ePHI at rest. AWS recommends encrypting ePHI at rest using AWS KMS-managed keys, with default encryption enabled across S3, EBS, RDS/Aurora, and DynamoDB.",
		Sources:     []Source{awsHipaaCompliance, awsHipaaEligible, awsConfigHipaaPack, awsHipaaGenAIArchitecture},
	},
	{
		Citation:    "164.312(b)",
		Section:     "164.312",
		Label:       "Audit controls",
		Designation: Standard,
		Topics:      []string{"audit controls", "audit", "logging", "logs", "monitoring", "activity"},
		AWSServices: []string{"AWS CloudTrail", "Amazon CloudWatch Logs", "AWS Config", "VPC Flow Logs", "Amazon S3 server access logging"},
		Guidance:    "Record and examine activity in systems that contain ePHI. Enable CloudTrail organization-wide, centralize CloudWatch Logs, track configuration with AWS Config, and retain logs per your policy.",
		Sources:     []Source{nist80066, awsHipaaCompliance, awsConfigHipaaPack, awsHipaaGenAIArchitecture},
	},
	{
		Citation:    "164.312(c)(1)",
		Section:     "164.312",
		Label:       "Integrity",
		Designation: Standard,
		Topics:      []string{"integrity", "alteration", "tampering", "improper modification", "destruction"},
		AWSServices: []string{"Amazon S3 Versioning", "Amazon S3 Object Lock", "AWS Backup", "AWS KMS"},
		Guidance:    "Protect ePHI from improper alteration or destruction using versioning, immutable storage (S3 Object Lock), backups, and access controls.",
		Sources:     []Source{nist80066, awsHipaaGenAIArchitecture},
	},
	{
		Citation:    "164.312(c)(2)",
		Section:     "164.312",
		Label:       "Mechanism to authenticate electronic protected health information",
		Designation: Addressable,
		Topics:      []string{"authenticate ephi", "corroborate", "checksum", "object lock", "tamper detection", "data integrity"},
		AWSServices: []string{"Amazon S3 checksums", "Amazon S3 Object Lock", "Amazon S3 Versioning", "AWS KMS"},
		Guidance:    "Corroborate that ePHI has not been altered or destroyed without authorization, for example with S3 checksums, object versioning, and immutable object lock.",
		Sources:     []Source{nist80066},
	},
	{
		Citation:    "164.312(d)",
		Section:     "164.312",
		Label:       "Person or entity authentication",
		Designation: Standard,
		Topics:      []string{"authentication", "mfa", "multi-factor", "identity verification", "login", "sign-in"},
		AWSServices: []string{"AWS IAM MFA", "AWS IAM Identity Center", "Amazon Cognito"},
		Guidance:    "Verify that a person or workload is who they claim before granting access. Enforce MFA for human access, federate workforce identity, and use Amazon Cognito for application end-user authentication.",
		Sources:     []Source{nist80066, awsHipaaCompliance, awsHipaaGenAIArchitecture},
	},
	{
		Citation:    "164.312(e)(1)",
		Section:     "164.312",
		Label:       "Transmission security",
		Designation: Standard,
		Topics:      []string{"transmission security", "in transit", "network", "tls", "data in motion"},
		AWSServices: []string{"Elastic Load Balancing (TLS policies)", "AWS Certificate Manager", "AWS PrivateLink", "VPC endpoints"},
		Guidance:    "Guard ePHI against unauthorized access while it travels over a network. Require TLS 1.2 or higher everywhere (for example via load balancer TLS policies) and keep traffic on private paths with VPC endpoints and PrivateLink.",
		Sources:     []Source{nist80066, awsHipaaCompliance, awsHipaaGenAIArchitecture},
	},
	{
		Citation:    "164.312(e)(2)(i)",
		Section:     "164.312",
		Label:       "Integrity controls",
		Designation: Addressable,
		Topics:      []string{"transmission integrity", "in-transit integrity", "improper modification in transit"},
		AWSServices: []string{"AWS Certificate Manager", "Elastic Load Balancing (TLS policies)"},
		Guidance:    "Ensure transmitted ePHI is not improperly modified without detection. TLS 1.2+ provides in-transit integrity; add request signing or checksums where appropriate.",
		Sources:     []Source{nist80066, awsHipaaCompliance},
	},
	{
		Citation:    "164.312(e)(2)(ii)",
		Section:     "164.312",
		Label:       "Encryption",
		Designation: Addressable,
		Topics:      []string{"encryption in transit", "encrypt transit", "tls", "https"},
		AWSServices: []string{"AWS Certificate Manager", "Elastic Load Balancing (TLS policies)", "Amazon S3 (aws:SecureTransport)", "VPC endpoints"},
		Guidance:    "Encrypt ePHI in transit whenever appropriate. Terminate TLS 1.2+ with ACM-managed certificates and enforce encryption in transit (for example, deny non-HTTPS access to S3 with aws:SecureTransport).",
		Sources:     []Source{awsHipaaCompliance, awsHipaaEligible, awsConfigHipaaPack, awsHipaaGenAIArchitecture},
	},
}

// administrativeSafeguards holds the parts of 45 CFR 164.308 verifiable from
// infrastructure-as-code. Most are organizational process (risk analysis,
// training, sanction policies) and stay out of scope, since the tool only reports
// observable technical facts. The exception is the data backup plan: RDS
// automated backups and DynamoDB point-in-time recovery are checkable.
var administrativeSafeguards = []Control{
	{
		Citation:    "164.308(a)(7)(ii)(A)",
		Section:     "164.308",
		Label:       "Data backup plan",
		Designation: Required,
		Topics:      []string{"backup", "backups", "data backup", "contingency", "recovery", "retrievable", "point-in-time", "pitr", "retention", "durability"},
		AWSServices: []string{"AWS Backup", "Amazon RDS automated backups", "Amazon DynamoDB point-in-time recovery", "Amazon S3 Versioning"},
		Guidance:    "Establish and maintain retrievable exact copies of ePHI. On AWS, enable automated backups on data stores (RDS BackupRetentionPeriod, DynamoDB point-in-time recovery) and consider centralizing and scheduling them with AWS Backup. Data backup is a Required implementation specification of the contingency-plan standard.",
		Sources:     []Source{nist80066, awsHipaaCompliance, awsConfigHipaaPack},
	},
	{
		Citation:    "164.308(a)(7)(ii)(B)",
		Section:     "164.308",
		Label:       "Disaster recovery plan",
		Designation: Required,
		Topics:      []string{"disaster recovery", "dr", "restore", "recover data", "failover", "cross-region", "resilience"},
		AWSServices: []string{"AWS Backup (cross-Region copy)", "Amazon S3 Cross-Region Replication", "Amazon RDS Multi-AZ and cross-Region snapshots", "AWS Elastic Disaster Recovery", "AWS Resilience Hub"},
		Guidance:    "Establish procedures to restore any loss of ePHI. On AWS, keep recoverable copies in another Region (AWS Backup cross-Region copy, S3 Cross-Region Replication, cross-Region snapshots), use multi-AZ data stores, and validate recovery objectives with AWS Resilience Hub. This is plan-level and not asserted from a single template.",
		Sources:     []Source{nist80066, awsHipaaCompliance},
	},
	{
		Citation:    "164.308(a)(7)(ii)(C)",
		Section:     "164.308",
		Label:       "Emergency mode operation plan",
		Designation: Required,
		Topics:      []string{"emergency mode", "continue operations", "business continuity", "critical processes"},
		AWSServices: []string{"Amazon Route 53 (failover routing)", "Multi-AZ and multi-Region architectures", "AWS Resilience Hub"},
		Guidance:    "Establish procedures to continue critical processes that protect ePHI while operating in emergency mode. Largely operational; on AWS, support it with multi-AZ/multi-Region failover designs and tested runbooks.",
		Sources:     []Source{nist80066},
	},
	{
		Citation:    "164.308(a)(7)(ii)(D)",
		Section:     "164.308",
		Label:       "Testing and revision procedures",
		Designation: Addressable,
		Topics:      []string{"testing", "revision", "dr test", "game day", "contingency testing"},
		AWSServices: []string{"AWS Resilience Hub", "AWS Fault Injection Service"},
		Guidance:    "Periodically test and revise contingency plans. On AWS, run recovery tests and failure-injection game days (AWS Fault Injection Service) and track resilience posture with AWS Resilience Hub.",
		Sources:     []Source{nist80066},
	},
	{
		Citation:    "164.308(a)(7)(ii)(E)",
		Section:     "164.308",
		Label:       "Applications and data criticality analysis",
		Designation: Addressable,
		Topics:      []string{"criticality analysis", "application criticality", "data criticality", "prioritization"},
		AWSServices: []string{"AWS Resilience Hub", "AWS Backup (assignment by criticality)"},
		Guidance:    "Assess the relative criticality of specific applications and data to prioritize contingency planning. On AWS, classify workloads (for example by tags) and set recovery objectives and backup plans accordingly.",
		Sources:     []Source{nist80066},
	},
	{
		Citation:    "164.308(b)(1)",
		Section:     "164.308",
		Label:       "Business associate contracts and other arrangements",
		Designation: Standard,
		Topics:      []string{"business associate", "baa", "hipaa eligible", "eligible service", "eligible services", "satisfactory assurances", "covered service"},
		AWSServices: []string{"AWS Artifact (AWS BAA)", "AWS HIPAA Eligible Services Reference"},
		Guidance:    "A covered entity may let a business associate handle ePHI only with satisfactory assurances (a BAA). On AWS this means accepting the AWS Business Associate Addendum and using only services on the AWS HIPAA Eligible Services Reference for ePHI; a service that is not HIPAA-eligible must not store, process, or transmit ePHI.",
		Sources:     []Source{awsHipaaEligible, awsHipaaCompliance, awsHipaaGenAIArchitecture},
	},
}
