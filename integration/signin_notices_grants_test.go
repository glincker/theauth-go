package integration

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

type snGrantFixture struct {
	*caFixture
	notices chan theauth.SigninNotice
	reports []theauth.SigninReport
	rmu     sync.Mutex
}

func newSNGrantFixture(t *testing.T, mutate func(*theauth.Config)) *snGrantFixture {
	t.Helper()
	f := &snGrantFixture{notices: make(chan theauth.SigninNotice, 8)}
	f.caFixture = newCAFixture(t, func(c *theauth.Config) {
		c.APITokens = &theauth.APITokensConfig{Abilities: []string{"read"},
			UserAbilities: func(context.Context, *theauth.User) ([]string, error) { return []string{"read"}, nil }}
		c.ConnectedApps.MaxApps = 1
		c.SigninNotices = &theauth.SigninNoticesConfig{ReportRateLimitPerIP: 1000,
			Notify: func(_ context.Context, n theauth.SigninNotice) error { f.notices <- n; return nil }}
		c.LifecycleHooks = &theauth.LifecycleHooks{OnReportedNotMe: func(_ context.Context, _ *theauth.User, r theauth.SigninReport) error {
			f.rmu.Lock()
			defer f.rmu.Unlock()
			f.reports = append(f.reports, r)
			return nil
		}}
		if mutate != nil {
			mutate(c)
		}
	})
	return f
}

type snVictim struct {
	user     theauth.User
	apiToken string
	clients  []theauth.RegisteredClient
	tokens   []theauth.TokenResponse
	report   string
}

// victim has an API token, two connected apps (more than MaxApps) and a reportable sign-in.
func (f *snGrantFixture) victim(email string) snVictim {
	f.t.Helper()
	ctx := context.Background()
	u, _ := f.user(email)
	hash, err := crypto.HashPassword(snPassword)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.store.SetUserPassword(ctx, u.ID, hash); err != nil {
		f.t.Fatal(err)
	}
	v := snVictim{user: u}
	raw, _, err := f.a.MintAPIToken(ctx, theauth.MintAPITokenInput{OwnerID: u.ID, OwnerKind: "user", Name: "backdoor", Abilities: []string{"read"}})
	if err != nil {
		f.t.Fatal(err)
	}
	v.apiToken = raw
	for _, name := range []string{"One", "Two"} {
		c := f.client(name)
		v.clients = append(v.clients, c)
		v.tokens = append(v.tokens, f.connect(u, c))
	}
	code, body := f.post("/auth/email-password/signin", `{"email":"`+email+`","password":"`+snPassword+`"}`)
	if code != http.StatusOK {
		f.t.Fatalf("signin: %d %s", code, body)
	}
	testutil.FlushSigninNoticesForTest(f.a)
	v.report = reportToken(f.t, <-f.notices)
	return v
}

func (f *snGrantFixture) post(path, body string) (int, string) {
	f.t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	ct := "application/json"
	if strings.HasPrefix(body, "token=") {
		ct = "application/x-www-form-urlencoded"
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Origin", "http://localhost")
	resp, err := psNoRedirect.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var b strings.Builder
	buf := make([]byte, 8192)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, b.String()
}

func (f *snGrantFixture) doReport(v snVictim) (int, string) {
	return f.post("/auth/signin-notices/report", "token="+v.report)
}

func (f *snGrantFixture) tokenWorks(v snVictim) bool {
	_, err := f.a.AuthenticateAPIToken(context.Background(), v.apiToken)
	return err == nil
}

func TestSigninNoticeReportKeepsGrantsByDefault(t *testing.T) {
	f := newSNGrantFixture(t, nil)
	v := f.victim("keep@example.test")
	code, body := f.doReport(v)
	if code != http.StatusOK || !strings.Contains(body, "Not changed: API tokens, connected app access.") {
		t.Fatalf("report = %d %s", code, body)
	}
	if !f.tokenWorks(v) || !f.active(v.clients[0], v.tokens[0].AccessToken) || len(f.revs) != 0 {
		t.Fatal("default report revoked tokens or grants")
	}
	if r := f.reports[0]; r.APITokensRevoked != 0 || len(r.ConnectedAppsRevoked) != 0 {
		t.Fatalf("report = %+v", r)
	}
}

func TestSigninNoticeReportRevokesTokensAndApps(t *testing.T) {
	f := newSNGrantFixture(t, func(c *theauth.Config) {
		c.SigninNotices.ReportRevokesAPITokens = true
		c.SigninNotices.ReportRevokesConnectedApps = true
	})
	bystander := f.victim("bystander@example.test")
	v := f.victim("victim@example.test")

	page, err := http.Get(f.srv.URL + "/auth/signin-notices/report?token=" + v.report)
	if err != nil {
		t.Fatal(err)
	}
	_ = page.Body.Close()
	if !f.tokenWorks(v) {
		t.Fatal("GET revoked the token")
	}

	// A failed revocation leaves the link usable.
	f.store.setFailure("watermark", errors.New("db down"))
	if code, _ := f.doReport(v); code != http.StatusInternalServerError {
		t.Fatalf("report during outage = %d", code)
	}
	f.store.setFailure("watermark", nil)
	code, body := f.doReport(v)
	if code != http.StatusOK || !strings.Contains(body, "Also revoked: API tokens, connected app access.") {
		t.Fatalf("report = %d %s", code, body)
	}
	if f.tokenWorks(v) {
		t.Fatal("API token survived the report")
	}
	list, err := f.a.ListConnectedApps(context.Background(), v.user.ID)
	if err != nil || len(list.Apps) != 0 {
		t.Fatalf("apps = %+v, %v", list, err)
	}
	for i, c := range v.clients {
		if _, err := f.refresh(c, v.tokens[i].RefreshToken); err == nil {
			t.Fatalf("refresh token of app %d survived", i)
		}
	}
	if !f.tokenWorks(bystander) || len(f.apps(bystander.user)) != 1 {
		t.Fatal("report reached another user")
	}
	f.rmu.Lock()
	defer f.rmu.Unlock()
	if len(f.reports) != 1 {
		t.Fatalf("hook calls = %d", len(f.reports))
	}
	got := slices.Clone(f.reports[0].ConnectedAppsRevoked)
	want := []string{v.clients[0].ClientID, v.clients[1].ClientID}
	slices.Sort(got)
	slices.Sort(want)
	// The token count belongs to the failed first attempt, which had already revoked it.
	if !slices.Equal(got, want) || f.reports[0].APITokensRevoked != 0 {
		t.Fatalf("report = %+v", f.reports[0])
	}
}

func TestSigninNoticeReportCountsRevokedTokens(t *testing.T) {
	f := newSNGrantFixture(t, func(c *theauth.Config) { c.SigninNotices.ReportRevokesAPITokens = true })
	v := f.victim("count@example.test")
	if code, body := f.doReport(v); code != http.StatusOK || !strings.Contains(body, "Also revoked: API tokens.") ||
		!strings.Contains(body, "Not changed: connected app access.") {
		t.Fatalf("report = %d %s", code, body)
	}
	if f.tokenWorks(v) || len(f.revs) != 0 {
		t.Fatal("wrong revocation scope")
	}
	if f.reports[0].APITokensRevoked != 1 {
		t.Fatalf("report = %+v", f.reports[0])
	}
}

func TestSigninNoticeReportOptionsNeedTheirFeature(t *testing.T) {
	for name, mutate := range map[string]func(*theauth.SigninNoticesConfig){
		"api tokens":     func(c *theauth.SigninNoticesConfig) { c.ReportRevokesAPITokens = true },
		"connected apps": func(c *theauth.SigninNoticesConfig) { c.ReportRevokesConnectedApps = true },
	} {
		cfg := &theauth.SigninNoticesConfig{Secret: psSecret}
		mutate(cfg)
		a, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost", SigninNotices: cfg})
		if err == nil {
			a.Close()
			t.Fatalf("%s: New accepted a report option without its feature", name)
		}
	}
}

// Grants with no live refresh token (a pending code, a device approval, an access token beside a
// revoked refresh token) end with the report too.
func TestSigninNoticeReportRevokesGrantsWithoutRefreshTokens(t *testing.T) {
	f := newSNGrantFixture(t, func(c *theauth.Config) {
		c.SigninNotices.ReportRevokesConnectedApps = true
		c.AuthorizationServer.DeviceAuthorization = &theauth.DeviceAuthorizationConfig{}
	})
	v := f.victim("hidden@example.test")
	codeOnly, tokenOnly := f.client("Code only"), f.client("Access only")
	cli := f.client("CLI", func(r *theauth.ClientRegistrationRequest) {
		r.GrantTypes = []string{theauth.GrantTypeDeviceCode, "refresh_token"}
		r.RedirectURIs, r.TokenEndpointAuthMethod = nil, "none"
	})
	pending := f.authorize(v.user, codeOnly)
	lone := f.connect(v.user, tokenOnly)
	f.revokeToken(tokenOnly, lone.RefreshToken)

	code, body := f.form("/oauth/device_authorization", cli, url.Values{"scope": {"files.read"}, "resource": {caResource}}, nil)
	if code != http.StatusOK {
		t.Fatalf("device_authorization: %d %v", code, body)
	}
	device := body["device_code"].(string)
	session, err := f.a.IssueSessionByUserID(context.Background(), v.user.ID, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequest(http.MethodPost, f.srv.URL+"/oauth/device",
		strings.NewReader(`{"user_code":"`+body["user_code"].(string)+`","action":"approve"}`))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost")
	r.AddCookie(&http.Cookie{Name: "theauth_session", Value: session})
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("approve: %v %v", resp, err)
	}
	_ = resp.Body.Close()
	time.Sleep(2 * time.Millisecond)

	if code, page := f.doReport(v); code != http.StatusOK {
		t.Fatalf("report = %d %s", code, page)
	}
	if _, err := f.exchange(pending); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("pending code = %v", err)
	}
	if f.active(tokenOnly, lone.AccessToken) {
		t.Fatal("access token without a refresh token survived")
	}
	if code, body := f.form("/oauth/token", cli, url.Values{"grant_type": {theauth.GrantTypeDeviceCode}, "device_code": {device}}, nil); code != http.StatusBadRequest {
		t.Fatalf("device poll: %d %v", code, body)
	}
	if _, err := f.mark(v.user, ""); err != nil {
		t.Fatalf("no user wide watermark: %v", err)
	}
	f.rmu.Lock()
	defer f.rmu.Unlock()
	got := slices.Clone(f.reports[0].ConnectedAppsRevoked)
	want := []string{v.clients[0].ClientID, v.clients[1].ClientID, codeOnly.ClientID, tokenOnly.ClientID, cli.ClientID}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("revoked = %v, want %v", got, want)
	}
}
