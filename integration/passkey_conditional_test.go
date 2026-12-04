package integration

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// onlySession returns the fixture user's single session.
func (f snFixture) onlySession(t *testing.T) *theauth.Session {
	t.Helper()
	list, err := f.store.ListUserSessions(context.Background(), f.user.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("sessions = %d, %v", len(list), err)
	}
	return &list[0]
}

func allowConditional(c *theauth.WebAuthnConfig) { c.AllowConditionalCreate = true }

const (
	registerBegin     = "/auth/webauthn/register/begin"
	conditionalBegin  = registerBegin + "?mediation=conditional"
	registerFinish    = "/auth/webauthn/register/finish"
	webauthnChallenge = "theauth_webauthn_chal"
)

// register runs one HTTP ceremony: begin on path, then finish with the authenticator's answer.
func (f snFixture) register(t *testing.T, sa *softAuthenticator, path, beginBody string, sess *http.Cookie, between func()) (snResp, snResp) {
	t.Helper()
	begin := f.do(t, http.MethodPost, path, beginBody, nil, sess)
	if begin.status != http.StatusOK {
		return begin, snResp{}
	}
	if between != nil {
		between()
	}
	body := sa.register(t, pkDecode[pkOptions](t, begin).PublicKey.Challenge)
	return begin, f.do(t, http.MethodPost, registerFinish, string(body), nil, sess, begin.cookies[webauthnChallenge])
}

func silentAuthenticator(t *testing.T) *softAuthenticator {
	sa := newSoftAuthenticator(t, "localhost", "http://localhost")
	sa.noUserPresence = true
	return sa
}

func (f snFixture) passkeyCount(t *testing.T) int {
	t.Helper()
	list, err := f.store.WebAuthnCredentialsByUserID(context.Background(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

func TestConditionalCreateAccepted(t *testing.T) {
	for name, c := range map[string]struct{ path, body string }{
		"query":     {conditionalBegin, ""},
		"json body": {registerBegin, `{"mediation":"conditional"}`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPKFixture(t, allowConditional)
			_, existing := f.passkey(t, f.user)
			f.take()
			sess := f.signin(t, f.user.Email).cookies["theauth_session"]
			f.take()
			sa := silentAuthenticator(t)
			begin, finish := f.register(t, sa, c.path, c.body, sess, func() { f.clock.advance(4 * time.Minute) })
			opts := pkDecode[pkOptions](t, begin)
			if opts.Mediation != "conditional" || opts.PublicKey.AuthenticatorSelection.ResidentKey != "required" ||
				len(opts.PublicKey.ExcludeCredentials) != 1 || opts.PublicKey.ExcludeCredentials[0].ID != softB64(existing.CredentialID) {
				t.Fatalf("options = %s", begin.body)
			}
			if finish.status != http.StatusCreated {
				t.Fatalf("finish = %d %s", finish.status, finish.body)
			}
			f.expectKinds(t, "conditional create", theauth.NoticePasskeyAdded)
			f.waitAudit(t, "passkey.registered")
			if r := f.passkeyLogin(t, sa, f.user.ID[:], nil); r.status != http.StatusOK {
				t.Fatalf("login with the new passkey = %d %s", r.status, r.body)
			}
		})
	}
}

func TestConditionalCreateOff(t *testing.T) {
	f := newPKFixture(t, nil)
	sess := f.signin(t, f.user.Email).cookies["theauth_session"]
	for name, c := range map[string]struct{ path, body string }{
		"query": {conditionalBegin, ""}, "json body": {registerBegin, `{"mediation":"conditional"}`},
	} {
		r := f.do(t, http.MethodPost, c.path, c.body, nil, sess)
		if r.status != http.StatusForbidden || !strings.Contains(r.body, `"conditional_create_disabled"`) || r.cookies[webauthnChallenge] != nil {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
	if _, _, err := f.a.BeginConditionalPasskeyRegistration(context.Background(), f.onlySession(t)); !errors.Is(err, theauth.ErrConditionalCreateDisabled) {
		t.Fatalf("Go API = %v", err)
	}
	_, finish := f.register(t, silentAuthenticator(t), registerBegin, "", sess, nil)
	if finish.status != http.StatusUnauthorized || f.passkeyCount(t) != 0 {
		t.Fatalf("normal ceremony without UP = %d %s", finish.status, finish.body)
	}
}

func TestConditionalCreateNormalCeremonyStillNeedsUserPresence(t *testing.T) {
	f := newPKFixture(t, allowConditional)
	sess := f.signin(t, f.user.Email).cookies["theauth_session"]
	for name, body := range map[string]string{"empty": "", "optional": `{"mediation":"optional"}`, "garbage": "{"} {
		begin, finish := f.register(t, silentAuthenticator(t), registerBegin, body, sess, nil)
		if strings.Contains(begin.body, "mediation") || finish.status != http.StatusUnauthorized {
			t.Fatalf("%s: begin %s finish %d %s", name, begin.body, finish.status, finish.body)
		}
	}
	if f.passkeyCount(t) != 0 {
		t.Fatal("a passkey without user presence was stored")
	}
}

func TestConditionalCreateRefused(t *testing.T) {
	refused := func(t *testing.T, r snResp) {
		t.Helper()
		if r.status != http.StatusForbidden || !strings.Contains(r.body, `"conditional_create_not_allowed"`) {
			t.Fatalf("= %d %s", r.status, r.body)
		}
	}
	t.Run("outside the window", func(t *testing.T) {
		f := newPKFixture(t, allowConditional)
		sess := f.signin(t, f.user.Email).cookies["theauth_session"]
		f.clock.advance(6 * time.Minute)
		r := f.do(t, http.MethodPost, conditionalBegin, "", nil, sess)
		refused(t, r)
	})
	t.Run("window ends before finish", func(t *testing.T) {
		f := newPKFixture(t, allowConditional)
		sess := f.signin(t, f.user.Email).cookies["theauth_session"]
		_, finish := f.register(t, silentAuthenticator(t), conditionalBegin, "", sess, func() { f.clock.advance(6 * time.Minute) })
		refused(t, finish)
		if f.passkeyCount(t) != 0 {
			t.Fatal("stored")
		}
	})
	t.Run("custom window", func(t *testing.T) {
		f := newPKFixture(t, func(c *theauth.WebAuthnConfig) { allowConditional(c); c.ConditionalCreateWindow = time.Minute })
		sess := f.signin(t, f.user.Email).cookies["theauth_session"]
		f.clock.advance(2 * time.Minute)
		refused(t, f.do(t, http.MethodPost, conditionalBegin, "", nil, sess))
	})
	t.Run("no password sign-in", func(t *testing.T) {
		f := newPKFixture(t, allowConditional)
		tok, err := f.a.IssueSessionByUserID(context.Background(), f.user.ID, snUA, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		refused(t, f.do(t, http.MethodPost, conditionalBegin, "", nil, &http.Cookie{Name: "theauth_session", Value: tok}))
	})
	t.Run("old password sign-in with a fresh second factor", func(t *testing.T) {
		f := newPKFixture(t, allowConditional)
		ctx := context.Background()
		sess := f.signin(t, f.user.Email).cookies["theauth_session"]
		f.clock.advance(30 * time.Minute)
		if err := f.a.RecordSessionAuth(ctx, f.onlySession(t), theauth.AMROTP); err != nil {
			t.Fatal(err)
		}
		refused(t, f.do(t, http.MethodPost, conditionalBegin, "", nil, sess))
	})
	t.Run("finished from another session", func(t *testing.T) {
		f := newPKFixture(t, allowConditional)
		first := f.signin(t, f.user.Email).cookies["theauth_session"]
		second := f.signin(t, f.user.Email).cookies["theauth_session"]
		begin := f.do(t, http.MethodPost, conditionalBegin, "", nil, first)
		body := silentAuthenticator(t).register(t, pkDecode[pkOptions](t, begin).PublicKey.Challenge)
		refused(t, f.do(t, http.MethodPost, registerFinish, string(body), nil, second, begin.cookies[webauthnChallenge]))
	})
	t.Run("go api without the session", func(t *testing.T) {
		f := newPKFixture(t, allowConditional)
		ctx := context.Background()
		f.signin(t, f.user.Email)
		current := f.onlySession(t)
		sa := silentAuthenticator(t)
		answer := func() (string, string) {
			creation, tok, err := f.a.BeginConditionalPasskeyRegistration(ctx, current)
			if err != nil {
				t.Fatal(err)
			}
			return tok, string(sa.register(t, softB64([]byte(creation.Response.Challenge))))
		}
		tok, body := answer()
		if _, err := f.a.FinishPasskeyRegistration(ctx, f.user.ID, tok, "k", strings.NewReader(body)); !errors.Is(err, theauth.ErrConditionalCreateNotAllowed) {
			t.Fatalf("finish without session = %v", err)
		}
		tok, body = answer()
		if _, err := f.a.FinishConditionalPasskeyRegistration(ctx, current, tok, "k", strings.NewReader(body)); err != nil {
			t.Fatalf("finish with session = %v", err)
		}
	})
}

func TestConditionalCreateConfig(t *testing.T) {
	for name, mutate := range map[string]func(*theauth.WebAuthnConfig){
		"with required user verification": func(c *theauth.WebAuthnConfig) { allowConditional(c); c.RequireUserVerification = true },
		"negative window":                 func(c *theauth.WebAuthnConfig) { c.ConditionalCreateWindow = -time.Second },
	} {
		wa := &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "pk", RPOrigins: []string{"http://localhost"}}
		mutate(wa)
		f := newSNFixture(t, nil)
		a, err := theauth.New(theauth.Config{Storage: f.store, BaseURL: "http://localhost", WebAuthn: wa})
		if err == nil {
			a.Close()
			t.Fatalf("%s: New accepted it", name)
		}
	}
}
