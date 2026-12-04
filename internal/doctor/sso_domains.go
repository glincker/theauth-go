package doctor

// DoctorSSODomainsUnverifiedRouting is the SSO domains finding ID. Stable; listed in
// docs/SECURITY-DOCTOR.md.
const DoctorSSODomainsUnverifiedRouting = "sso_domains.unverified_routing"

func ssoDomainsFindingIDs() []string { return []string{DoctorSSODomainsUnverifiedRouting} }

func checkSSODomains(in Input) []Finding {
	if !in.SSODomainsEnabled || in.SSODomainsRequireVerified {
		return nil
	}
	return []Finding{fnd(DoctorSSODomainsUnverifiedRouting, SeverityHigh,
		"SAML sign-in accepts unverified email domains",
		"SSODomains.RequireVerified is off, so SAML sign-in does not check domain ownership: a connection's identity provider can assert an address in any domain, and the account created or matched for it is not tied to a proven domain. Discovery itself routes only by verified domains.",
		"Verify the domains of every connection, then set SSODomains.RequireVerified.")}
}
