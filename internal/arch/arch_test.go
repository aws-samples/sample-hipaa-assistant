package arch

import (
	"strings"
	"testing"
)

func reasons(notes []Note) map[string]string {
	byCitation := map[string]string{}
	for _, n := range notes {
		byCitation[n.Citation] = n.Reason
	}
	return byCitation
}

func TestReviewAnchorsDataStoreAndPublicComponents(t *testing.T) {
	notes := reasons(Review([]string{"Amazon S3 (patient records)", "public Application Load Balancer", "Amazon RDS"}))

	if !strings.Contains(notes["164.312(a)(2)(iv)"], "Amazon S3") {
		t.Errorf("encryption note should anchor to the data stores, got %q", notes["164.312(a)(2)(iv)"])
	}
	if !strings.Contains(notes["164.312(e)(1)"], "public") {
		t.Errorf("transmission note should call out public components, got %q", notes["164.312(e)(1)"])
	}
}

func TestReviewAlwaysIncludesCoreSafeguards(t *testing.T) {
	notes := reasons(Review([]string{"Amazon EC2"}))
	for _, citation := range []string{"164.312(a)(1)", "164.312(d)", "164.312(b)", "164.312(e)(1)", "164.312(c)(1)"} {
		if _, ok := notes[citation]; !ok {
			t.Errorf("expected core safeguard %s to always apply", citation)
		}
	}
}

func TestReviewAuditPresenceChangesGuidance(t *testing.T) {
	without := reasons(Review([]string{"Amazon S3", "Amazon RDS"}))["164.312(b)"]
	with := reasons(Review([]string{"Amazon S3", "CloudWatch Logs"}))["164.312(b)"]
	if !strings.Contains(without, "No audit") {
		t.Errorf("expected an audit reminder when none present, got %q", without)
	}
	if strings.Contains(with, "No audit") {
		t.Errorf("did not expect the audit reminder when logging is present, got %q", with)
	}
}

func TestReviewWordBoundaryAvoidsSubstringFalsePositives(t *testing.T) {
	// "Republic" contains "public" as a substring but must not be treated as a
	// public/internet-facing component.
	notes := reasons(Review([]string{"Republic Bank portal"}))
	if strings.Contains(notes["164.312(e)(1)"], "Republic") {
		t.Errorf("substring 'public' in 'Republic' should not flag it as public, got %q", notes["164.312(e)(1)"])
	}
}
