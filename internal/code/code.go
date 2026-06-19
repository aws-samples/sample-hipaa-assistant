// Package code reviews application source for a small set of high-precision,
// HIPAA-relevant anti-patterns and cites each to a Security Rule control.
//
// Code review is judgment-heavy, so this stays deliberately conservative: it
// flags a few clear, defensible patterns line by line and returns the matched
// line as evidence. The assistant is expected to add judgment, in particular
// whether the code actually handles ePHI. Findings are advisory, never a
// determination of compliance.
package code

import (
	"regexp"
	"strings"
)

// Finding is a potential, advisory HIPAA-relevant issue found in source code.
type Finding struct {
	Line        int
	Snippet     string
	Citation    string
	Issue       string
	Remediation string
}

type rule struct {
	citation    string
	issue       string
	remediation string
	match       func(line string) bool
}

var (
	tlsVerificationDisabled = regexp.MustCompile(`(?i)(verify\s*=\s*false|insecureskipverify\s*:\s*true|rejectunauthorized\s*:\s*false|curlopt_ssl_verifypeer\s*,\s*(0|false)|NSAllowsArbitraryLoads)`)
	weakCryptoAlgorithm     = regexp.MustCompile(`(?i)(\b(md5|sha-?1|rc4)\b\s*[.(]|["'](md5|sha-?1|rc4|3?des)["']|[/_]ecb[/_])`)
	awsAccessKeyLiteral     = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	credentialLiteral       = regexp.MustCompile(`(?i)\b(password|passwd|secret|api_?key|token)\b\s*[:=]\s*["'][^"']{6,}["']`)
	loggingCall             = regexp.MustCompile(`(?i)\b(log|logger|logging|console\.(log|info|debug|warn|error)|print|println|printf|fmt\.print|system\.out)\b`)
	phiIdentifier           = regexp.MustCompile(`(?i)\b(ssn|social_security|date_of_birth|dob|mrn|medical_record|patient_name|diagnosis|icd-?10|ephi)\b`)
	placeholderSecret       = regexp.MustCompile(`(?i)(xxx|placeholder|example|changeme|your[-_]?|<.*>|\$\{)`)
)

var rules = []rule{
	{
		citation:    "164.312(e)(1)",
		issue:       "TLS certificate verification appears to be disabled; ePHI in transit would not be protected against interception.",
		remediation: "Enable TLS certificate verification and require TLS 1.2 or higher for any connection that may carry ePHI.",
		match:       tlsVerificationDisabled.MatchString,
	},
	{
		citation:    "164.312(a)(2)(iv)",
		issue:       "A weak or broken cryptographic algorithm (MD5/SHA-1/DES/RC4/ECB) is referenced; it is not appropriate for protecting ePHI.",
		remediation: "Use a current algorithm (for example AES-256 for encryption, SHA-256 or stronger for hashing). Confirm this code path does not protect ePHI before dismissing.",
		match:       weakCryptoAlgorithm.MatchString,
	},
	{
		citation:    "164.312(a)(1)",
		issue:       "A credential or key appears to be hardcoded; this weakens access control over systems that may hold ePHI.",
		remediation: "Move secrets to a secrets manager (for example AWS Secrets Manager) and load them at runtime; never commit credentials to source.",
		match: func(line string) bool {
			if awsAccessKeyLiteral.MatchString(line) {
				return true
			}
			return credentialLiteral.MatchString(line) && !placeholderSecret.MatchString(line)
		},
	},
	{
		citation:    "164.312(a)(1)",
		issue:       "Raw ePHI (for example SSN or MRN) may be written to application logs, placing it in a system that must then enforce access controls.",
		remediation: "Redact or omit ePHI from logs. Log identifiers or references instead of raw ePHI values.",
		match: func(line string) bool {
			return loggingCall.MatchString(line) && phiIdentifier.MatchString(line)
		},
	},
}

const maxSnippet = 200

// Review scans source line by line and returns advisory, cited findings, each
// carrying the matched line as verifiable evidence.
func Review(source []byte) []Finding {
	var findings []Finding
	for index, raw := range strings.Split(string(source), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || isComment(line) {
			continue
		}
		for _, r := range rules {
			if r.match(line) {
				findings = append(findings, Finding{
					Line:        index + 1,
					Snippet:     snippet(line),
					Citation:    r.citation,
					Issue:       r.issue,
					Remediation: r.remediation,
				})
			}
		}
	}
	return findings
}

// isComment reports whether a trimmed line is a comment, so prose in comments
// (for example the word "password" in a doc comment) does not produce a finding.
// Lines starting with "*" are not treated as comments, to avoid skipping C
// pointer dereferences.
func isComment(line string) bool {
	for _, prefix := range []string{"//", "/*", "#", "--", "<!--"} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func snippet(line string) string {
	if len(line) > maxSnippet {
		return line[:maxSnippet] + "..."
	}
	return line
}
