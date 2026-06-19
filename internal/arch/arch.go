// Package arch turns a list of architecture components (as identified by a
// multimodal assistant from a diagram) into a cited, advisory checklist of the
// HIPAA Security Rule controls that apply and what to verify.
//
// This package never sees an image. The assistant's vision extracts the
// components and data flows; arch maps them to the Technical Safeguards and
// anchors each control to the components that trigger it. Output is advisory:
// a diagram shows topology, not configuration, so this says what to confirm,
// never that the architecture is or is not compliant.
package arch

import (
	"regexp"
	"strings"
)

// Note is one applicable control and why it applies to this architecture.
type Note struct {
	Citation string
	Reason   string
}

var (
	dataStoreKeywords = []string{"s3", "bucket", "rds", "aurora", "dynamodb", "database",
		"ebs", "efs", "redshift", "documentdb", "elasticache", "datastore", "data store", "warehouse"}
	publicKeywords = []string{"public", "internet", "internet-facing", "cloudfront",
		"api gateway", "load balancer", "alb", "nlb", "elb", "ingress"}
	auditKeywords = []string{"cloudtrail", "cloudwatch", "logging", "logs", "audit", "config"}

	// Word-boundary matchers so a keyword matches a whole token, not a substring
	// (for example "public" must not match inside "Republic").
	dataStoreRE = wordRegexp(dataStoreKeywords)
	publicRE    = wordRegexp(publicKeywords)
	auditRE     = wordRegexp(auditKeywords)
)

// wordRegexp builds a case-insensitive, word-boundary alternation over keywords.
func wordRegexp(keywords []string) *regexp.Regexp {
	parts := make([]string, len(keywords))
	for i, k := range keywords {
		parts[i] = regexp.QuoteMeta(k)
	}
	return regexp.MustCompile(`(?i)\b(` + strings.Join(parts, "|") + `)\b`)
}

// Review returns the applicable Technical Safeguards for the given components.
func Review(components []string) []Note {
	var dataStores, public []string
	hasAudit := false
	for _, c := range components {
		if dataStoreRE.MatchString(c) {
			dataStores = append(dataStores, c)
		}
		if publicRE.MatchString(c) {
			public = append(public, c)
		}
		if auditRE.MatchString(c) {
			hasAudit = true
		}
	}

	var notes []Note
	if len(dataStores) > 0 {
		notes = append(notes, Note{"164.312(a)(2)(iv)",
			"Data stores are present (" + strings.Join(dataStores, ", ") +
				"); confirm ePHI is encrypted at rest (for example SSE-KMS, RDS StorageEncrypted)."})
	}
	if len(public) > 0 {
		notes = append(notes, Note{"164.312(e)(1)",
			"Public or internet-facing components are present (" + strings.Join(public, ", ") +
				"); confirm TLS 1.2+ in transit and minimize public exposure of ePHI."})
	} else {
		notes = append(notes, Note{"164.312(e)(1)",
			"Confirm ePHI is encrypted in transit (TLS 1.2+) between all components."})
	}
	notes = append(notes, Note{"164.312(a)(1)",
		"Restrict access to ePHI to authorized identities (IAM least privilege, security groups, resource policies)."})
	notes = append(notes, Note{"164.312(d)",
		"Verify the identities that access ePHI; enforce MFA and strong authentication."})
	if hasAudit {
		notes = append(notes, Note{"164.312(b)",
			"Confirm CloudTrail and CloudWatch cover every system handling ePHI and that logs are retained and protected."})
	} else {
		notes = append(notes, Note{"164.312(b)",
			"No audit or logging component was identified; ensure CloudTrail and CloudWatch Logs record activity on systems handling ePHI."})
	}
	notes = append(notes, Note{"164.312(c)(1)",
		"Protect ePHI from improper alteration or destruction (versioning, backups, immutable storage where appropriate)."})
	return notes
}
