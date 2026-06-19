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
	"regexp"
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

var terraformMarker = regexp.MustCompile(`(?m)^\s*resource\s+"`)

// ScanIaC detects the IaC dialect from the content and returns cited findings.
func ScanIaC(content []byte) ([]Finding, error) {
	if terraformMarker.Match(content) {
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

// ScanCloudFormation applies the CloudFormation rules to normalized resources.
func ScanCloudFormation(resources []Resource) []Finding {
	return scanWith(resources, cloudformationRules, auditTrailCheck("AWS::CloudTrail::Trail"))
}

// ScanTerraform applies the Terraform rules to normalized resources.
func ScanTerraform(resources []Resource) []Finding {
	return scanWith(resources, terraformRules, auditTrailCheck("aws_cloudtrail"))
}

func scanWith(resources []Resource, rules []rule, templateCheck func([]Resource) []Finding) []Finding {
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
	return append(findings, templateCheck(resources)...)
}

// auditTrailCheck flags the absence of any audit trail of the given type, since
// §164.312(b) requires recording activity on systems that contain ePHI.
func auditTrailCheck(trailType string) func([]Resource) []Finding {
	return func(resources []Resource) []Finding {
		for _, r := range resources {
			if r.Type == trailType {
				return nil
			}
		}
		return []Finding{{
			Resource:    "(template)",
			Citation:    "164.312(b)",
			Issue:       "No " + trailType + " defined; audit controls require recording and examining activity on systems that contain ePHI.",
			Remediation: "Configure an audit trail (" + trailType + ", multi-region, with log-file validation) and centralize logs for retention and review.",
		}}
	}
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
			if cfnHasOpenIngress(r.Properties) {
				return "Security group allows ingress from 0.0.0.0/0 or ::/0; restrict network access to ePHI systems.", true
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
		citation:     "164.312(e)(1)",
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
		citation:     "164.312(e)(1)",
		remediation:  "Restrict ingress cidr_blocks to specific ranges or source security groups, or front the workload with a private endpoint.",
		check: func(r Resource) (string, bool) {
			if terraformHasOpenIngress(r.Properties) {
				return "aws_security_group allows ingress from 0.0.0.0/0 or ::/0; restrict network access to ePHI systems.", true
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
