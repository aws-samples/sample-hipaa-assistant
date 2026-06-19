// Package iac scans infrastructure-as-code for potential HIPAA Security Rule
// gaps. Findings are advisory and cited to a control; they flag candidates for
// human review, because the scanner cannot know which resources actually hold
// ePHI. Parsers normalize IaC into a common Resource model so the rules stay
// independent of the source format (CloudFormation, Terraform).
package iac

import "strings"

// Resource is a normalized IaC resource, independent of source format.
type Resource struct {
	Name       string
	Type       string
	Properties map[string]any
}

// Finding is a potential, advisory HIPAA gap tied to a control citation.
type Finding struct {
	Resource string
	Type     string
	Citation string
	Issue    string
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

// Scan applies the cited rules to normalized resources and returns findings.
func Scan(resources []Resource) []Finding {
	var findings []Finding
	for _, r := range resources {
		for _, ru := range resourceRules {
			if ru.resourceType != r.Type {
				continue
			}
			if issue, flagged := ru.check(r); flagged {
				findings = append(findings, Finding{
					Resource:    r.Name,
					Type:        r.Type,
					Citation:    ru.citation,
					Issue:       issue,
					Remediation: ru.remediation,
				})
			}
		}
	}
	return append(findings, auditControlFindings(resources)...)
}

// auditControlFindings is a template-level check: §164.312(b) requires recording
// activity on systems that contain ePHI, so a template with no trail is flagged.
func auditControlFindings(resources []Resource) []Finding {
	for _, r := range resources {
		if r.Type == "AWS::CloudTrail::Trail" {
			return nil
		}
	}
	return []Finding{{
		Resource:    "(template)",
		Citation:    "164.312(b)",
		Issue:       "No AWS::CloudTrail::Trail defined; audit controls require recording and examining activity on systems that contain ePHI.",
		Remediation: "Define an AWS::CloudTrail::Trail (multi-region, with log-file validation) and centralize logs for retention and review.",
	}}
}

var resourceRules = []rule{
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
		citation:     "164.312(e)(1)",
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
		citation:     "164.312(e)(1)",
		remediation:  "Replace 0.0.0.0/0 or ::/0 ingress with specific CIDRs or source security groups, or front the workload with a private endpoint.",
		check: func(r Resource) (string, bool) {
			if hasOpenIngress(r.Properties) {
				return "Security group allows ingress from 0.0.0.0/0 or ::/0; restrict network access to ePHI systems.", true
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

func hasOpenIngress(properties map[string]any) bool {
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
