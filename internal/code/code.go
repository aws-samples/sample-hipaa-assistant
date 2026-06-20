// Package code supplies the HIPAA Security Rule concerns to check when reviewing
// application source that may handle ePHI.
//
// Code review is judgment-heavy, so the analysis is left to the AI assistant
// (which can read the code in context and reason about whether a path actually
// handles ePHI). This package's job is only to ground that review: it provides
// the cited checklist of concerns, each tied to a control, so the assistant's
// findings trace to verbatim regulation text. It performs no pattern matching
// itself.
package code

import "strings"

// Concern is a HIPAA-relevant thing to look for in application source, tied to a
// Security Rule control. The assistant performs the analysis; this is the cited
// checklist that grounds it.
type Concern struct {
	Citation string // the Security Rule control this concern maps to
	Topic    string // short label
	LookFor  string // what the assistant should look for in the code
}

// Concerns returns the application-code review checklist. Each concern maps to a
// control already in the catalog, so the verbatim CFR can be attached.
func Concerns() []Concern {
	return []Concern{
		{
			Citation: "164.312(e)(1)",
			Topic:    "Encryption in transit",
			LookFor:  "TLS or certificate verification disabled (for example verify=False, InsecureSkipVerify=true, rejectUnauthorized=false), or ePHI sent over plaintext HTTP.",
		},
		{
			Citation: "164.312(a)(2)(iv)",
			Topic:    "Weak cryptography",
			LookFor:  "Weak or broken algorithms used to protect ePHI (MD5, SHA-1, DES, RC4, ECB mode) instead of current ones such as AES-256 or SHA-256.",
		},
		{
			Citation: "164.312(a)(1)",
			Topic:    "Access control and secrets",
			LookFor:  "Hardcoded credentials, API keys, or tokens, and missing authorization checks before ePHI is read or written.",
		},
		{
			Citation: "164.312(b)",
			Topic:    "Audit and logging",
			LookFor:  "Raw ePHI (for example SSN, MRN, date of birth, diagnosis) written to logs, or access to ePHI that is not logged.",
		},
	}
}

// ConcernByCitation returns the concern for a control citation, if it is one of
// the recognized application-code concerns. review_code uses this to validate
// the citations the assistant attaches to its findings, so a finding can never
// carry a fabricated citation. The input is normalized first (see
// normalizeCitation) so cosmetic formatting from a model — brackets, the
// section sign, a "45 CFR" prefix, surrounding whitespace — does not cause a
// correctly-grounded finding to be rejected.
func ConcernByCitation(citation string) (Concern, bool) {
	norm := normalizeCitation(citation)
	for _, c := range Concerns() {
		if c.Citation == norm {
			return c, true
		}
	}
	return Concern{}, false
}

// normalizeCitation reduces a model-supplied citation to its bare CFR code
// (e.g. "164.312(e)(1)") by stripping decorations a model may echo from the
// prompt or add on its own: surrounding brackets, the section sign, a "45 CFR"
// prefix, and whitespace. It never strips parentheses, which are part of the
// citation itself.
func normalizeCitation(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "[]")
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "§")
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, "45 CFR"); ok {
		s = strings.TrimSpace(rest)
	}
	s = strings.TrimPrefix(s, "§")
	return strings.TrimSpace(s)
}

// Citations returns the recognized application-code concern citations.
func Citations() []string {
	concerns := Concerns()
	out := make([]string, len(concerns))
	for i, c := range concerns {
		out[i] = c.Citation
	}
	return out
}
