package integration

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

const dxPath = "/auth/me/export"

func dxConfig(c *theauth.Config) {
	c.DataExport = &theauth.DataExportConfig{
		RateLimitPerUser: 1000,
		Extra: func(_ context.Context, id theauth.ULID) (map[string]any, error) {
			return map[string]any{"plan": "pro", "owner": id.String()}, nil
		},
	}
	c.PersistentSessions = &theauth.PersistentSessionsConfig{Secret: psSecret}
	c.SigninNotices = &theauth.SigninNoticesConfig{Notify: func(context.Context, theauth.SigninNotice) error { return nil }}
	c.EmailChange = &theauth.EmailChangeConfig{}
	c.AgentIdentity = &theauth.AgentConfig{}
	c.Audit = &theauth.AuditConfig{FlushInterval: 5 * time.Millisecond}
}

// dxSeeded holds what seeding one user created: strings the owner must see and secrets nobody may.
type dxSeeded struct {
	visible []string
	secrets []string
}

// dxSeed gives the user one row of everything the export covers. tag keeps users apart.
func dxSeed(t *testing.T, f *caFixture, u theauth.User, org theauth.ULID, tag string) dxSeeded {
	t.Helper()
	ctx := context.Background()
	s := f.store.Store
	now := time.Now().UTC()
	var out dxSeeded
	secret := func(kind string) []byte {
		v := "SECRET-" + kind + "-" + tag + "-0123456789abcdef"
		out.secrets = append(out.secrets, v)
		return []byte(v)
	}
	see := func(v string) string {
		out.visible = append(out.visible, v)
		return v
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	must(s.SetUserPassword(ctx, u.ID, string(secret("password-hash"))))
	_, err := s.CreateSession(ctx, theauth.Session{
		ID: newULIDForTest(), UserID: u.ID, TokenHash: secret("session-hash"), UserAgent: see("ua-session-" + tag),
		IP: "203.0.113.77", CreatedAt: now, ExpiresAt: now.Add(time.Hour), AuthLevel: theauth.AuthLevelFull,
		AuthMethods: []string{theauth.AMRPassword}, AuthTime: now, CredentialID: string(secret("credential-id")),
	})
	must(err)
	_, err = s.UpsertOAuthAccount(ctx, theauth.OAuthAccount{
		ID: newULIDForTest(), UserID: u.ID, Provider: "github", ProviderUserID: see("gh-subject-" + tag),
		AccessTokenEnc: secret("oauth-access"), RefreshTokenEnc: secret("oauth-refresh"), CreatedAt: now, UpdatedAt: now,
	})
	must(err)
	conn, err := s.InsertSAMLConnection(ctx, theauth.SAMLConnection{
		ID: newULIDForTest(), OrganizationID: org, IdPEntityID: "https://idp.example/" + tag, IdPSSOURL: "https://idp.example/sso",
		IdPX509Cert: "cert", SPEntityID: "sp", CreatedAt: now, UpdatedAt: now,
	})
	must(err)
	_, err = s.UpsertSAMLIdentity(ctx, theauth.SAMLIdentity{ID: newULIDForTest(), ConnectionID: conn.ID, UserID: u.ID, NameID: see("saml-subject-" + tag), CreatedAt: now})
	must(err)
	_, err = s.InsertWebAuthnCredential(ctx, theauth.WebAuthnCredential{
		ID: newULIDForTest(), UserID: u.ID, CredentialID: []byte("cred-" + tag), PublicKey: secret("passkey-public-key"),
		Name: see("passkey-" + tag), AAGUID: []byte("0123456789abcdef"), CreatedAt: now,
	})
	must(err)
	must(s.UpsertPendingTOTPSecret(ctx, theauth.TOTPSecret{UserID: u.ID, SecretEnc: secret("totp"), CreatedAt: now, UpdatedAt: now}))
	must(s.ConfirmTOTPSecret(ctx, u.ID, now))
	must(s.InsertRecoveryCodes(ctx, []theauth.RecoveryCode{{ID: newULIDForTest(), UserID: u.ID, CodeHash: secret("recovery"), CreatedAt: now}}))
	must(s.InsertTrustedDevice(ctx, theauth.TrustedDevice{
		ID: newULIDForTest(), UserID: u.ID, TokenHash: secret("trusted-device"), Label: see("trusted-" + tag),
		IP: "203.0.113.78", CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	_, err = s.InsertAPIToken(ctx, theauth.APIToken{
		ID: newULIDForTest(), OwnerID: u.ID, OwnerKind: theauth.OwnerKindUser, Name: see("token-" + tag),
		Abilities: []string{"files:read"}, TokenHash: secret("api-token-hash"), Hint: string(secret("api-token-hint")), CreatedAt: now,
	})
	must(err)
	famID := newULIDForTest()
	must(s.CreateSessionFamily(ctx, theauth.SessionFamilyRecord{
		ID: famID, UserID: u.ID, SessionID: newULIDForTest(), VerifierHash: secret("remember-verifier"), Method: "password",
		Label: see("family-" + tag), IP: "203.0.113.79", CreatedAt: now, RotatedAt: now, LastUsedAt: now,
		IdleTimeout: time.Hour, ExpiresAt: now.Add(time.Hour), ParentGeneration: -1, RerotatedFrom: -1,
	}))
	must(s.RecordKnownDevice(ctx, u.ID, secret("known-device"), now))
	must(s.CreateSigninReport(ctx, theauth.SigninReportRecord{
		ID: newULIDForTest(), UserID: u.ID, TokenHash: secret("report-token"), DeviceHash: secret("report-device"),
		UserAgent: see("ua-report-" + tag), IPPrefix: "203.0.113.0/24", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	must(s.CreateEmailChange(ctx, theauth.EmailChangeRecord{
		ID: newULIDForTest(), UserID: u.ID, Kind: theauth.EmailChangeKindConfirm, TokenHash: secret("email-change-token"),
		OldEmail: u.Email, NewEmail: see("next-" + tag + "@example.test"), CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	must(s.UpsertOrganizationMember(ctx, theauth.OrganizationMember{OrganizationID: org, UserID: u.ID, Role: theauth.OrgRoleMember, JoinedAt: now}))
	role, err := s.InsertRole(ctx, theauth.Role{ID: newULIDForTest(), OrganizationID: &org, Name: see("role-" + tag), CreatedAt: now, UpdatedAt: now})
	must(err)
	must(s.GrantUserRole(ctx, theauth.UserRole{UserID: u.ID, RoleID: role.ID, GrantedAt: now}))

	client := f.client("App " + tag)
	pending := f.authorize(u, client)
	grant, err := f.exchange(pending)
	must(err)
	see(client.ClientID)
	out.secrets = append(out.secrets, grant.AccessToken, grant.RefreshToken, client.ClientSecret, pending.code, pending.verifier)

	agent, agentSecret, err := f.a.CreateAgent(ctx, theauth.CreateAgentInput{Owner: theauth.AgentOwner{UserID: &u.ID}, Name: see("agent-" + tag), Scope: []string{"files.read"}})
	must(err)
	out.secrets = append(out.secrets, agentSecret.Secret)
	creds, err := s.AgentCredentialsByAgentID(ctx, agent.ID)
	must(err)
	for _, c := range creds {
		out.secrets = append(out.secrets, string(c.ValueEnc))
	}
	d, err := f.a.GrantDelegation(ctx, theauth.GrantDelegationInput{UserID: u.ID, AgentID: agent.ID, Scope: []string{"files.read"}, Resource: caResource, MaxDurationSeconds: 60})
	must(err)
	see(d.ID.String())

	must(s.InsertAuditEvents(ctx, []theauth.AuditEvent{{
		ID: newULIDForTest(), ActorUserID: &u.ID, Action: see("test.own_" + tag), TargetType: "user", TargetID: u.ID.String(),
		IP: "192.0.2.55", Metadata: map[string]any{"note": string(secret("audit-metadata"))}, CreatedAt: now,
	}, {
		ID: newULIDForTest(), ActorUserID: &u.ID, Action: "test.code_" + tag, TargetType: "oauth_code",
		TargetID: string(secret("audit-code-hash")), CreatedAt: now,
	}}))
	return out
}

// dxForms lists the ways a secret could end up in a JSON document.
func dxForms(secret string) []string {
	b := []byte(secret)
	h := testutil.HashTokenForTest(secret)
	out := []string{secret}
	for _, v := range [][]byte{b, h} {
		out = append(out, base64.StdEncoding.EncodeToString(v), base64.RawStdEncoding.EncodeToString(v),
			base64.URLEncoding.EncodeToString(v), base64.RawURLEncoding.EncodeToString(v), hex.EncodeToString(v))
	}
	return out
}

func dxDoc(t *testing.T, body string) (doc struct {
	Version     int                        `json:"version"`
	GeneratedAt time.Time                  `json:"generatedAt"`
	Sections    map[string]json.RawMessage `json:"sections"`
}) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("decode: %v in %s", err, body)
	}
	return doc
}

func dxGet(t *testing.T, url string, hdr map[string]string, cookie *http.Cookie) (int, http.Header, string) {
	t.Helper()
	r := snFixture{srv: &httptest.Server{URL: url}}.do(t, http.MethodGet, dxPath, "", hdr, cookie)
	return r.status, r.header, r.body
}

var dxAllSections = []string{
	"profile", "identities", "sessions", "rememberedDevices", "passkeys", "totp", "trustedDevices", "apiKeys",
	"organizations", "roles", "connectedApps", "knownDevices", "signinReports", "pendingEmailChange", "agents",
	"delegations", "auditLogs", "extra",
}

func TestDataExportFullAndIsolated(t *testing.T) {
	f := newCAFixture(t, dxConfig)
	ctx := context.Background()
	u, cookie := f.user("dx@example.test")
	other, _ := f.user("dx-other@example.test")
	u.ExternalID, u.GivenName = "scim-ext-mine", "Given-mine"
	if err := f.store.UpdateUserSCIM(ctx, u); err != nil {
		t.Fatal(err)
	}
	org, err := f.store.InsertOrganization(ctx, theauth.Organization{ID: newULIDForTest(), Name: "Acme", Slug: "acme", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	mine := dxSeed(t, f, u, org.ID, "mine")
	theirs := dxSeed(t, f, other, org.ID, "theirs")
	// Another user acting on this one, and this one acting on another.
	if err := f.store.InsertAuditEvents(ctx, []theauth.AuditEvent{
		{ID: newULIDForTest(), ActorUserID: &other.ID, Action: "test.done_to_me", TargetType: "user", TargetID: u.ID.String(), IP: "198.51.100.9", UserAgent: "ua-admin-theirs", CreatedAt: time.Now()},
		{ID: newULIDForTest(), ActorUserID: &u.ID, Action: "test.done_by_me", TargetType: "user", TargetID: other.ID.String(), IP: "192.0.2.56", CreatedAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}

	status, hdr, body := dxGet(t, f.srv.URL, nil, cookie)
	if status != http.StatusOK {
		t.Fatalf("export: %d %s", status, body)
	}
	if got := hdr.Get("Content-Disposition"); got != `attachment; filename="theauth-export-`+u.ID.String()+`.json"` {
		t.Fatalf("disposition = %q", got)
	}
	if hdr.Get("Cache-Control") != "no-store" || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("headers = %v", hdr)
	}
	doc := dxDoc(t, body)
	if doc.Version != theauth.DataExportVersion || doc.GeneratedAt.IsZero() || len(doc.Sections) != len(dxAllSections) {
		t.Fatalf("version %d, sections %d", doc.Version, len(doc.Sections))
	}
	for _, name := range dxAllSections {
		raw, ok := doc.Sections[name]
		if !ok || strings.Contains(string(raw), "unavailable") {
			t.Errorf("section %s = %s", name, raw)
		}
	}
	for _, want := range append(mine.visible, "dx@example.test", "scim-ext-mine", "Given-mine", "Acme", "203.0.113.0/24", "192.0.2.0/24", "App mine", `"plan":"pro"`) {
		if !strings.Contains(body, want) {
			t.Errorf("export lacks %q", want)
		}
	}
	for _, s := range append(mine.secrets, theirs.secrets...) {
		for _, form := range dxForms(s) {
			if s != "" && strings.Contains(body, form) {
				t.Errorf("export leaks %q (as %q)", s, form)
			}
		}
	}
	token := cookie.Value
	for _, form := range dxForms(token) {
		if strings.Contains(body, form) {
			t.Errorf("export leaks the session token as %q", form)
		}
	}
	for _, leak := range append(theirs.visible, other.ID.String(), "dx-other@example.test", "ua-admin-theirs", "198.51.100", "203.0.113.77", "192.0.2.55") {
		if strings.Contains(body, leak) {
			t.Errorf("export contains %q", leak)
		}
	}
	var audit theauth.DataExportAuditLog
	if err := json.Unmarshal(doc.Sections["auditLogs"], &audit); err != nil {
		t.Fatal(err)
	}
	seen := map[string]theauth.DataExportAuditEvent{}
	for _, e := range audit.Events {
		seen[e.Action] = e
	}
	if e := seen["test.done_to_me"]; e.ActorUserID != "other" || e.TargetID != u.ID.String() || e.IPPrefix != "" || e.UserAgent != "" {
		t.Errorf("done to me = %+v", e)
	}
	if e := seen["test.done_by_me"]; e.ActorUserID != u.ID.String() || e.TargetID != "other" || e.IPPrefix != "192.0.2.0/24" {
		t.Errorf("done by me = %+v", e)
	}
	if e := seen["test.code_mine"]; e.Action == "" || e.TargetID != "" {
		t.Errorf("code event = %+v", e)
	}

	// The export is audited, and the Go method returns the same shape.
	deadline := time.Now().Add(3 * time.Second)
	for {
		evs, _, err := f.a.QueryAudit(ctx, theauth.AuditQuery{Action: theauth.AuditDataExported})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) == 1 && evs[0].TargetID == u.ID.String() && evs[0].ActorUserID != nil && *evs[0].ActorUserID == u.ID {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit = %+v", evs)
		}
		time.Sleep(5 * time.Millisecond)
	}
	exp, err := f.a.ExportUserData(ctx, u.ID)
	if err != nil || len(exp.Sections) != len(dxAllSections) {
		t.Fatalf("ExportUserData: %v, %d sections", err, len(exp.Sections))
	}
	if _, err := f.a.ExportUserData(ctx, newULIDForTest()); !errors.Is(err, theauth.ErrStorageNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
}

// dxCore hides every optional capability of the memory store.
type dxCore struct{ theauth.CoreStorage }

func TestDataExportUnavailableWithoutCapability(t *testing.T) {
	store := memory.New()
	a, err := theauth.New(theauth.Config{CoreStorage: dxCore{store}, BaseURL: "http://localhost", DataExport: &theauth.DataExportConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	u, err := store.CreateUser(context.Background(), theauth.User{ID: newULIDForTest(), Email: "core@example.test", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := a.ExportUserData(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(exp)
	if err != nil {
		t.Fatal(err)
	}
	doc := dxDoc(t, string(raw))
	for _, name := range []string{"sessions", "rememberedDevices", "passkeys", "totp", "trustedDevices", "apiKeys", "organizations", "roles", "knownDevices", "signinReports", "pendingEmailChange", "auditLogs"} {
		if got := string(doc.Sections[name]); got != `{"unavailable":true}` {
			t.Errorf("%s = %q", name, got)
		}
	}
	if got := string(doc.Sections["identities"]); got != `{"oauth":{"unavailable":true},"saml":{"unavailable":true}}` {
		t.Errorf("identities = %s", got)
	}
	// Features that are off, and an unset Extra, leave no section at all.
	for _, name := range []string{"connectedApps", "agents", "delegations", "extra"} {
		if _, ok := doc.Sections[name]; ok {
			t.Errorf("%s present", name)
		}
	}
	if !strings.Contains(string(doc.Sections["profile"]), "core@example.test") {
		t.Errorf("profile = %s", doc.Sections["profile"])
	}
}

func newDXFixture(t *testing.T, cfg theauth.DataExportConfig) snFixture {
	t.Helper()
	return newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.SigninNotices = nil
		c.DataExport = &cfg
	})
}

func TestDataExportCallerChecks(t *testing.T) {
	f := newDXFixture(t, theauth.DataExportConfig{RateLimitPerUser: 1000})
	tok, _, c := ecSession(t, f, f.user)
	ecCode(t, f.do(t, http.MethodGet, dxPath, "", nil), http.StatusUnauthorized, "")
	ecCode(t, f.do(t, http.MethodGet, dxPath, "", map[string]string{"Authorization": "Bearer " + tok}), http.StatusForbidden, "session_required")
	ecCode(t, f.do(t, http.MethodGet, dxPath, "", map[string]string{"Authorization": "bearer " + tok}, c), http.StatusForbidden, "session_required")
	ecCode(t, f.do(t, http.MethodGet, dxPath, "", nil, c), http.StatusOK, "")
	f.clock.advance(11 * time.Minute)
	ecCode(t, f.do(t, http.MethodGet, dxPath, "", nil, c), http.StatusForbidden, "auth.recent_auth_required")
}

func TestDataExportRateLimitPerUser(t *testing.T) {
	f := newDXFixture(t, theauth.DataExportConfig{})
	_, _, c := ecSession(t, f, f.user)
	_, _, c2 := ecSession(t, f, f.user)
	for i, cookie := range []*http.Cookie{c, c2, c} {
		if r := f.do(t, http.MethodGet, dxPath, "", nil, cookie); r.status != http.StatusOK {
			t.Fatalf("export %d: %d %s", i, r.status, r.body)
		}
	}
	r := f.do(t, http.MethodGet, dxPath, "", nil, c2)
	if r.status != http.StatusTooManyRequests || r.header.Get("Retry-After") == "" || r.header.Get("Content-Disposition") != "" {
		t.Fatalf("fourth export: %d %v %s", r.status, r.header, r.body)
	}
	_, _, oc := ecSession(t, f, f.mkUser(t, "dx-second@example.test"))
	ecCode(t, f.do(t, http.MethodGet, dxPath, "", nil, oc), http.StatusOK, "")
}

// dxFailing fails one list call by name.
type dxFailing struct {
	*memory.Store
	op string
}

var errDX = errors.New("boom-storage-detail")

func (s *dxFailing) fail(op string) error {
	if s.op == op {
		return errDX
	}
	return nil
}

func (s *dxFailing) OAuthAccountsByUserID(ctx context.Context, id theauth.ULID) ([]theauth.OAuthAccount, error) {
	if err := s.fail("oauth"); err != nil {
		return nil, err
	}
	return s.Store.OAuthAccountsByUserID(ctx, id)
}

func (s *dxFailing) TOTPSecretByUserID(ctx context.Context, id theauth.ULID) (*theauth.TOTPSecret, error) {
	if err := s.fail("totp"); err != nil {
		return nil, err
	}
	return s.Store.TOTPSecretByUserID(ctx, id)
}

func (s *dxFailing) ListKnownDevices(ctx context.Context, id theauth.ULID) ([]theauth.KnownDeviceRecord, error) {
	if err := s.fail("devices"); err != nil {
		return nil, err
	}
	return s.Store.ListKnownDevices(ctx, id)
}

func (s *dxFailing) QueryAuditEvents(ctx context.Context, q theauth.AuditQuery) ([]theauth.AuditEvent, string, error) {
	if err := s.fail("audit"); err != nil {
		return nil, "", err
	}
	return s.Store.QueryAuditEvents(ctx, q)
}

func TestDataExportFailsWhole(t *testing.T) {
	for _, op := range []string{"oauth", "totp", "devices", "audit", "extra"} {
		t.Run(op, func(t *testing.T) {
			store := &dxFailing{Store: memory.New(), op: op}
			a, err := theauth.New(theauth.Config{Storage: store, BaseURL: "http://localhost", DataExport: &theauth.DataExportConfig{
				Extra: func(context.Context, theauth.ULID) (map[string]any, error) { return nil, store.fail("extra") },
			}})
			if err != nil {
				t.Fatal(err)
			}
			r := chi.NewRouter()
			a.Mount(r)
			srv := httptest.NewServer(r)
			t.Cleanup(func() { srv.Close(); a.Close() })
			u, err := store.CreateUser(context.Background(), theauth.User{ID: newULIDForTest(), Email: op + "@example.test", CreatedAt: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			exp, err := a.ExportUserData(context.Background(), u.ID)
			if !errors.Is(err, errDX) || exp.Sections != nil {
				t.Fatalf("export = %+v, %v", exp, err)
			}
			tok, err := a.IssueSessionByUserID(context.Background(), u.ID, "ua", "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			status, hdr, body := dxGet(t, srv.URL, nil, &http.Cookie{Name: "theauth_session", Value: tok})
			if status != http.StatusInternalServerError || hdr.Get("Content-Disposition") != "" || strings.Contains(body, "boom") {
				t.Fatalf("http = %d %s", status, body)
			}
		})
	}
}

func TestDataExportSectionsFilterAndAuditLimit(t *testing.T) {
	f := newDXFixture(t, theauth.DataExportConfig{Sections: []string{theauth.DataExportSectionProfile, theauth.DataExportSectionAuditLogs}, AuditLimit: 250})
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)
	var evs []theauth.AuditEvent
	for i := range 300 {
		e := theauth.AuditEvent{ID: newULIDForTest(), Action: "test.n", TargetType: "user", TargetID: f.user.ID.String(), CreatedAt: base.Add(time.Duration(i) * time.Second)}
		if i%2 == 0 {
			e.ActorUserID = &f.user.ID
		}
		evs = append(evs, e)
	}
	if err := f.store.InsertAuditEvents(ctx, evs); err != nil {
		t.Fatal(err)
	}
	exp, err := f.a.ExportUserData(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	log, ok := exp.Sections[theauth.DataExportSectionAuditLogs].(theauth.DataExportAuditLog)
	if !ok || len(exp.Sections) != 2 || len(log.Events) != 250 || !log.Truncated {
		t.Fatalf("sections %d, audit %d truncated %v", len(exp.Sections), len(log.Events), log.Truncated)
	}
	if !log.Events[0].CreatedAt.Equal(evs[299].CreatedAt) || !log.Events[249].CreatedAt.Equal(evs[50].CreatedAt) {
		t.Fatalf("window %v .. %v", log.Events[0].CreatedAt, log.Events[249].CreatedAt)
	}
}

func TestDataExportOffAndConfig(t *testing.T) {
	f := newSNFixture(t, nil)
	_, _, c := ecSession(t, f, f.user)
	if r := f.do(t, http.MethodGet, dxPath, "", nil, c); r.status != http.StatusNotFound {
		t.Fatalf("route mounted: %d %s", r.status, r.body)
	}
	if _, err := f.a.ExportUserData(context.Background(), f.user.ID); !errors.Is(err, theauth.ErrDataExportDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	for _, bad := range []theauth.DataExportConfig{
		{RecentAuth: -1}, {AuditLimit: -1}, {RateLimitPerUser: -1}, {Sections: []string{"passwords"}},
	} {
		if _, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost", DataExport: &bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
