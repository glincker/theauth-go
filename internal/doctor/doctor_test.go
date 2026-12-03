package doctor

import (
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/apitokens"
)

func secureInput() Input {
	return Input{
		BaseURL: "https://app.example.com", SecureCookie: true,
		RateLimitPerIP: 5, TrustedProxies: 1,
		GraceFailures: 3, UserMaxFailures: 10, MFAMaxFailures: 5,
		PasswordMinLength: 12, HasBreachChecker: true,
		BootstrapOn: true, UserCount: 1,
		TOTPEnabled: true, WebAuthnEnabled: true, AdminCount: UnknownCount, AdminsWithoutMF: UnknownCount,
		SessionTTL: 24 * time.Hour, IdleTimeout: time.Hour,
		TokensKnown: true, SessionsExpired: UnknownCount,
		EncryptionKeyLen: 32, AuditConfigured: true, AuditSinkCount: 1,
		HasProviders: true, OAuthReturnTo: 1,
		CookieName: "theauth_session", SecurityHeaders: true,
	}
}

func TestDoctorChecks(t *testing.T) {
	cases := []struct {
		name  string
		id    string
		sev   Severity
		insec func(*Input)
	}{
		{"signup open", DoctorSignupOpen, SeverityMedium, func(i *Input) { i.BootstrapOn = false }},
		{"signup open via reopen", DoctorSignupOpen, SeverityMedium, func(i *Input) { i.BootstrapOpen = true }},
		{"signup open via oauth", DoctorSignupOpen, SeverityMedium, func(i *Input) { i.OAuthSignupOpen = true }},
		{"bootstrap off zero users", DoctorBootstrapOff, SeverityCritical, func(i *Input) { i.BootstrapOn = false; i.UserCount = 0 }},
		{"proxies empty", DoctorTrustedProxies, SeverityMedium, func(i *Input) { i.TrustedProxies = 0 }},
		{"cookie insecure", DoctorSecureCookie, SeverityHigh, func(i *Input) { i.BaseURL = "http://app.example.com"; i.SecureCookie = false }},
		{"csrf off", DoctorCSRFDisabled, SeverityHigh, func(i *Input) { i.CSRFDisabled = true }},
		{"throttle off", DoctorThrottleDisabled, SeverityHigh, func(i *Input) { i.ThrottleDisabled = true }},
		{"remember lifetime long", DoctorPersistentLifetimeLong, SeverityMedium, func(i *Input) {
			i.PersistentEnabled, i.PersistentIdle, i.PersistentAbsolute = true, 24*time.Hour, 400*24*time.Hour
		}},
		{"remember idle missing", DoctorPersistentIdleMissing, SeverityMedium, func(i *Input) {
			i.PersistentEnabled, i.PersistentIdle, i.PersistentAbsolute = true, 10*24*time.Hour, 10*24*time.Hour
		}},
		{"connected apps without consent", DoctorConnectedNoConsent, SeverityMedium, func(i *Input) {
			i.ConnectedAppsEnabled, i.ConnectedAppsDenylist = true, true
		}},
		{"connected apps without denylist", DoctorConnectedNoDenylist, SeverityLow, func(i *Input) {
			i.ConnectedAppsEnabled, i.ConnectedAppsConsent = true, true
		}},
		{"connected apps without clock skew", DoctorConnectedNoSkew, SeverityLow, func(i *Input) {
			i.ConnectedAppsEnabled, i.ConnectedAppsConsent, i.ConnectedAppsDenylist, i.ConnectedAppsNoSkew = true, true, true, true
		}},
		{"authzen unlimited", DoctorAuthZENNoRateLimit, SeverityMedium, func(i *Input) { i.AuthZENUnlimited = true }},
		{"authzen without authorize", DoctorAuthZENNoAuthorize, SeverityLow, func(i *Input) { i.AuthZENNoAuthorize = true }},
		{"captcha fail open", DoctorCaptchaFailOpen, SeverityMedium, func(i *Input) { i.CaptchaFailOpen = true }},
		{"captcha without hostname", DoctorCaptchaNoHostname, SeverityLow, func(i *Input) { i.CaptchaNoHostname = true }},
		{"unknown passkey signal on a shared rp id", DoctorWebAuthnUnknownSignalShared, SeverityMedium, func(i *Input) {
			i.WebAuthnConfigured, i.WebAuthnSignalUnknown, i.BaseURL, i.WebAuthnRPID = true, true, "https://app.example.com", "example.com"
			i.WebAuthnOrigins = []string{"https://app.example.com"}
		}},
		{"email change undeliverable", DoctorEmailChangeNoDelivery, SeverityHigh, func(i *Input) { i.EmailChangeEnabled, i.EmailChangeUndeliverable = true, true }},
		{"email change without forced reset", DoctorEmailChangeNoForcedReset, SeverityLow, func(i *Input) { i.EmailChangeEnabled, i.EmailChangeNoForcedReset = true, true }},
		{"sso routing by unverified claims", DoctorSSODomainsUnverifiedRouting, SeverityHigh, func(i *Input) { i.SSODomainsEnabled = true }},
		{"signin notices undeliverable", DoctorSigninNoticesNoDelivery, SeverityMedium, func(i *Input) { i.SigninNoticesUndeliverable = true }},
		{"throttle lax", DoctorThrottleLax, SeverityMedium, func(i *Input) { i.UserMaxFailures = 500 }},
		{"min length", DoctorPasswordMinLength, SeverityMedium, func(i *Input) { i.PasswordMinLength = 8 }},
		{"no breach checker", DoctorPasswordNoBreach, SeverityInfo, func(i *Input) { i.HasBreachChecker = false }},
		{"admin no totp", DoctorAdminNoTOTP, SeverityHigh, func(i *Input) { i.AdminCount = 2; i.AdminsWithoutMF = 1 }},
		{"no second factor", DoctorNoSecondFactor, SeverityMedium, func(i *Input) { i.TOTPEnabled = false; i.WebAuthnEnabled = false }},
		{"session ttl", DoctorSessionTTLLong, SeverityMedium, func(i *Input) { i.SessionTTL = 90 * 24 * time.Hour }},
		{"no idle", DoctorSessionNoIdle, SeverityLow, func(i *Input) { i.IdleTimeout = 0 }},
		{"token no expiry", DoctorTokenNoExpiry, SeverityHigh, func(i *Input) { i.TokensNoExpiry = 2 }},
		{"token beyond year", DoctorTokenLongExpiry, SeverityMedium, func(i *Input) { i.TokensBeyondYear = 1 }},
		{"token root", DoctorTokenRoot, SeverityHigh, func(i *Input) { i.TokensRoot = 1 }},
		{"agent token long", DoctorAgentTokenLong, SeverityMedium, func(i *Input) { i.AgentTokensLong = 1 }},
		{"tokens unpruned", DoctorTokensUnpruned, SeverityInfo, func(i *Input) { i.TokensExpired = 3 }},
		{"sessions unpruned", DoctorSessionsUnpruned, SeverityInfo, func(i *Input) { i.SessionsExpired = 3 }},
		{"key missing with providers", DoctorEncryptionKey, SeverityHigh, func(i *Input) { i.EncryptionKeyLen = 0; i.EncryptionNeeded = true }},
		{"key short unused", DoctorEncryptionKey, SeverityLow, func(i *Input) { i.EncryptionKeyLen = 16 }},
		{"audit missing", DoctorAuditSink, SeverityLow, func(i *Input) { i.AuditConfigured = false }},
		{"audit no sink", DoctorAuditSink, SeverityLow, func(i *Input) { i.AuditSinkCount = 0 }},
		{"rpid mismatch", DoctorWebAuthnRPID, SeverityHigh, func(i *Input) { i.WebAuthnConfigured = true; i.WebAuthnRPID = "other.com" }},
		{"redirect allowlist", DoctorRedirectAllowList, SeverityInfo, func(i *Input) { i.OAuthReturnTo = 0 }},
		{"cookie domain without prefix", DoctorCookieDomain, SeverityMedium, func(i *Input) { i.CookieDomain = "example.com" }},
		{"samesite none unpartitioned", DoctorCookieNoneOpen, SeverityLow, func(i *Input) { i.CookieSameSite = "none" }},
		{"security headers off on https", DoctorSecurityHeadersOff, SeverityInfo, func(i *Input) { i.SecurityHeaders = false }},
		{"saml tracker in memory", DoctorSAMLTracker, SeverityLow, func(i *Input) { i.HasSAML = true; i.SAMLTrackerMemory = true }},
		{"cors wildcard with credentials", DoctorCORSLoose, SeverityLow, func(i *Input) { i.CORSPublicWildcard = true; i.CORSCredentials = true }},
		{"cors token without origins", DoctorCORSLoose, SeverityLow, func(i *Input) { i.CORSTokenEnabled = true }},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.id] = true
		t.Run(tc.name+"/secure", func(t *testing.T) {
			rep := Build(secureInput())
			for _, f := range rep.Findings {
				if f.ID == tc.id {
					t.Fatalf("secure config produced %s", tc.id)
				}
			}
		})
		t.Run(tc.name+"/insecure", func(t *testing.T) {
			in := secureInput()
			tc.insec(&in)
			var got *Finding
			for _, f := range Build(in).Findings {
				if f.ID == tc.id {
					f := f
					got = &f
				}
			}
			if got == nil {
				t.Fatalf("expected finding %s", tc.id)
			}
			if got.Severity != tc.sev {
				t.Fatalf("severity %s, want %s", got.Severity, tc.sev)
			}
			if got.Title == "" || got.Detail == "" || got.Remediation == "" || got.DocsAnchor == "" {
				t.Fatalf("incomplete finding: %+v", got)
			}
		})
	}
	for _, id := range DoctorFindingIDs() {
		if !covered[id] {
			t.Errorf("finding %s has no table case", id)
		}
	}
	if got := Build(secureInput()).Findings; len(got) != 0 {
		t.Fatalf("secure baseline should be clean, got %+v", got)
	}
}

func TestDoctorSecureCookieLocalhostExempt(t *testing.T) {
	in := secureInput()
	in.BaseURL, in.SecureCookie = "http://localhost:8080", false
	for _, f := range Build(in).Findings {
		if f.ID == DoctorSecureCookie {
			t.Fatal("localhost must not be flagged")
		}
	}
}

func TestDoctorWebAuthnParentDomainOK(t *testing.T) {
	in := secureInput()
	in.WebAuthnConfigured, in.WebAuthnRPID = true, "example.com"
	for _, f := range Build(in).Findings {
		if f.ID == DoctorWebAuthnRPID {
			t.Fatal("parent domain RP ID must be accepted")
		}
	}
}

func TestDoctorUnknownCapabilitiesSkipped(t *testing.T) {
	in := secureInput()
	in.TokensKnown = false
	in.TokensNoExpiry, in.TokensRoot = 5, 5
	in.UserCount = UnknownCount
	in.BootstrapOn = false
	in.OAuthSignupOpen = false
	for _, f := range Build(in).Findings {
		switch f.ID {
		case DoctorTokenNoExpiry, DoctorTokenRoot, DoctorBootstrapOff:
			t.Fatalf("%s must be skipped when its data is unavailable", f.ID)
		}
	}
}

func TestTallyTokens(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	revoked := now
	toks := []apitokens.APIToken{
		{CreatedAt: now, ExpiresAt: nil},
		{CreatedAt: now, ExpiresAt: at(400 * 24 * time.Hour)},
		{CreatedAt: now, ExpiresAt: at(time.Hour), Abilities: []string{"read", apitokens.AbilityRoot}},
		{CreatedAt: now, ExpiresAt: at(48 * time.Hour), Kind: apitokens.APITokenKindAgent},
		{CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: at(-time.Hour)},
		{CreatedAt: now, ExpiresAt: nil, RevokedAt: &revoked},
	}
	in := Input{Now: now}
	TallyTokens(&in, toks)
	if in.TokensNoExpiry != 1 || in.TokensBeyondYear != 1 || in.TokensRoot != 1 || in.AgentTokensLong != 1 || in.TokensExpired != 1 {
		t.Fatalf("tally wrong: %+v", in)
	}
}

func TestCheckPersistentSessions(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name string
		in   Input
		want []string
	}{
		{"off", Input{}, nil},
		{"defaults", Input{PersistentEnabled: true, PersistentIdle: 30 * day, PersistentAbsolute: 90 * day}, nil},
		{"long absolute", Input{PersistentEnabled: true, PersistentIdle: 30 * day, PersistentAbsolute: 365 * day}, []string{DoctorPersistentLifetimeLong}},
		{"idle equals absolute", Input{PersistentEnabled: true, PersistentIdle: 60 * day, PersistentAbsolute: 60 * day}, []string{DoctorPersistentLifetimeLong, DoctorPersistentIdleMissing}},
		{"idle above absolute", Input{PersistentEnabled: true, PersistentIdle: 10 * day, PersistentAbsolute: 7 * day}, []string{DoctorPersistentIdleMissing}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := checkPersistentSessions(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("findings = %+v, want %v", got, tc.want)
			}
			for i, f := range got {
				if f.ID != tc.want[i] {
					t.Fatalf("finding %d = %s, want %s", i, f.ID, tc.want[i])
				}
			}
		})
	}
}
