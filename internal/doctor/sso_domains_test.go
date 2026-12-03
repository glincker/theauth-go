package doctor

import (
	"strings"
	"testing"
)

func TestSSODomainsUnverifiedRoutingNamesTheGap(t *testing.T) {
	got := checkSSODomains(Input{SSODomainsEnabled: true})
	if len(got) != 1 || got[0].Severity != SeverityHigh {
		t.Fatalf("findings = %+v", got)
	}
	text := strings.ToLower(got[0].Title + " " + got[0].Detail + " " + got[0].Remediation)
	for _, want := range []string{"saml", "domain", "ownership", "requireverified"} {
		if !strings.Contains(text, want) {
			t.Errorf("finding does not mention %q: %s", want, text)
		}
	}
	// SAML links an existing account only when the organization alone holds it.
	if strings.Contains(text, "any connection admin") || strings.Contains(text, "take over") {
		t.Errorf("finding overstates what SAML sign-in can reach: %s", text)
	}
	if len(checkSSODomains(Input{SSODomainsEnabled: true, SSODomainsRequireVerified: true})) != 0 {
		t.Fatal("reported with RequireVerified on")
	}
}
