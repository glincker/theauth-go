package integration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

type captchaSpy struct {
	mu     sync.Mutex
	inputs []theauth.CaptchaInput
	fail   error
	block  bool
}

func (s *captchaSpy) Verify(ctx context.Context, in theauth.CaptchaInput) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inputs = append(s.inputs, in)
	if s.block {
		<-ctx.Done()
		return ctx.Err()
	}
	if s.fail != nil {
		return s.fail
	}
	if in.Token != "good" {
		return errors.New("bad token " + in.Token)
	}
	return nil
}

func (s *captchaSpy) calls() []theauth.CaptchaInput {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]theauth.CaptchaInput(nil), s.inputs...)
}

func newCaptchaFixture(t *testing.T, cc *theauth.CaptchaConfig, mutate ...func(*theauth.Config)) snFixture {
	t.Helper()
	return newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.SigninNotices = nil
		c.Captcha = cc
		for _, m := range mutate {
			m(c)
		}
	})
}

// guardedRoutes lists each default endpoint with a body its handler accepts.
var guardedRoutes = []struct {
	endpoint, path, body, action string
	ok                           int
}{
	{theauth.CaptchaSignUp, "/auth/email-password/signup", `{"email":"new@example.test","password":"correct horse battery staple"%s}`, "sign_up", http.StatusCreated},
	{theauth.CaptchaSignIn, "/auth/email-password/signin", `{"email":"sn@example.test","password":"` + snPassword + `"%s}`, "sign_in", http.StatusOK},
	{theauth.CaptchaMagicLink, "/auth/magic-link", `{"email":"sn@example.test"%s}`, "magic_link", http.StatusOK},
	{theauth.CaptchaPasswordReset, "/auth/email-password/forgot", `{"email":"sn@example.test"%s}`, "reset_password", http.StatusOK},
}

func TestCaptchaGuardsDefaultRoutes(t *testing.T) {
	for _, rt := range guardedRoutes {
		t.Run(rt.endpoint, func(t *testing.T) {
			spy := &captchaSpy{}
			f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: spy, Hostname: "app.example.com"})
			plain := fmt.Sprintf(rt.body, "")
			r := f.do(t, http.MethodPost, rt.path, plain, nil)
			if r.status != http.StatusBadRequest || !strings.Contains(r.body, `"code":"captcha_required"`) || len(spy.calls()) != 0 {
				t.Fatalf("missing: %d %s", r.status, r.body)
			}
			r = f.do(t, http.MethodPost, rt.path, plain, map[string]string{"X-Captcha-Token": "forged-token"})
			if r.status != http.StatusBadRequest || !strings.Contains(r.body, `"code":"captcha_failed"`) || strings.Contains(r.body, "forged") || r.cookies["theauth_session"] != nil {
				t.Fatalf("invalid: %d %s", r.status, r.body)
			}
			if n := len(f.sink.mails); n != 0 {
				t.Fatalf("a refused request sent %d mails", n)
			}
			// The token travels in the body and the handler still reads the whole body.
			r = f.do(t, http.MethodPost, rt.path, fmt.Sprintf(rt.body, `,"captchaToken":"good"`), nil)
			if r.status != rt.ok {
				t.Fatalf("body token: %d %s", r.status, r.body)
			}
			got := spy.calls()
			last := got[len(got)-1]
			if last.Token != "good" || last.Action != rt.action || last.Hostname != "app.example.com" || last.RemoteIP != "127.0.0.1" {
				t.Fatalf("input %+v", last)
			}
			ev := f.pollAudit(t, theauth.AuditCaptchaFailed)
			if strings.Contains(fmt.Sprint(ev), "forged") || ev.Metadata["endpoint"] != rt.endpoint {
				t.Fatalf("audit %+v", ev)
			}
		})
	}
}

func TestCaptchaHeaderToken(t *testing.T) {
	spy := &captchaSpy{}
	f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: spy, TokenHeader: "X-Bot-Check"})
	r := f.do(t, http.MethodPost, "/auth/email-password/signin", `{"email":"sn@example.test","password":"`+snPassword+`","captchaToken":"nope"}`, map[string]string{"X-Bot-Check": "good"})
	if r.status != http.StatusOK {
		t.Fatalf("header wins: %d %s", r.status, r.body)
	}
}

func TestCaptchaOnlyConfiguredRoutes(t *testing.T) {
	spy := &captchaSpy{}
	f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: spy, Endpoints: []string{theauth.CaptchaSignUp}})
	f.signin(t, f.user.Email)
	for _, p := range []string{"/auth/magic-link", "/auth/email-password/forgot"} {
		if r := f.do(t, http.MethodPost, p, `{"email":"sn@example.test"}`, nil); r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", p, r.status, r.body)
		}
	}
	r := f.do(t, http.MethodPost, "/auth/email-password/signup", `{"email":"x@example.test","password":"correct horse battery staple"}`, nil)
	if r.status != http.StatusBadRequest || len(spy.calls()) != 0 {
		t.Fatalf("signup: %d %s", r.status, r.body)
	}
}

func TestCaptchaOff(t *testing.T) {
	f := newCaptchaFixture(t, nil)
	f.signin(t, f.user.Email)
	if r := f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test"}`, nil); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

func TestCaptchaVerifierFailure(t *testing.T) {
	down := fmt.Errorf("%w: provider down", theauth.ErrCaptchaUnavailable)
	cases := []struct {
		name     string
		spy      *captchaSpy
		failOpen bool
		want     int
	}{
		{"unavailable", &captchaSpy{fail: down}, false, http.StatusBadRequest},
		{"unavailable fail open", &captchaSpy{fail: down}, true, http.StatusOK},
		{"timeout", &captchaSpy{block: true}, false, http.StatusBadRequest},
		{"timeout fail open", &captchaSpy{block: true}, true, http.StatusOK},
		// A rejection is not an outage: failing open must not let a bad token through.
		{"rejected fail open", &captchaSpy{}, true, http.StatusBadRequest},
	}
	for _, tc := range cases {
		f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: tc.spy, FailOpen: tc.failOpen, Timeout: 50 * time.Millisecond})
		r := f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test"}`, map[string]string{"X-Captcha-Token": "t"})
		if r.status != tc.want || (tc.want != http.StatusOK && !strings.Contains(r.body, "captcha_failed")) {
			t.Errorf("%s: %d %s", tc.name, r.status, r.body)
		}
		if got := hasFinding(f.a, theauth.DoctorCaptchaFailOpen); got != tc.failOpen {
			t.Errorf("%s: doctor %v", tc.name, got)
		}
		// Even failing open, a request without a token is refused.
		if r := f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test"}`, nil); r.status != http.StatusBadRequest {
			t.Errorf("%s without token: %d", tc.name, r.status)
		}
	}
}

func TestCaptchaSizeCaps(t *testing.T) {
	spy := &captchaSpy{}
	f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: spy, MaxTokenBytes: 8, MaxBodyBytes: 128})
	r := f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test"}`, map[string]string{"X-Captcha-Token": "123456789"})
	if r.status != http.StatusBadRequest || !strings.Contains(r.body, "captcha_failed") {
		t.Fatalf("long token: %d %s", r.status, r.body)
	}
	big := `{"email":"sn@example.test","pad":"` + strings.Repeat("a", 200) + `","captchaToken":"good"}`
	if r = f.do(t, http.MethodPost, "/auth/magic-link", big, nil); r.status != http.StatusBadRequest {
		t.Fatalf("oversize body: %d %s", r.status, r.body)
	}
	if len(spy.calls()) != 0 {
		t.Fatal("verifier saw an oversize request")
	}
	// With the token in the header the body is not buffered, so the handler gets all of it.
	if r = f.do(t, http.MethodPost, "/auth/magic-link", big, map[string]string{"X-Captcha-Token": "good"}); r.status != http.StatusOK {
		t.Fatalf("header token with large body: %d %s", r.status, r.body)
	}
}

// Requests without a captcha must not spend a victim's per email budget.
func TestCaptchaRunsBeforeEmailLimit(t *testing.T) {
	f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: &captchaSpy{}}, func(c *theauth.Config) { c.RateLimitPerEmail = 1 })
	for range 5 {
		f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test"}`, nil)
	}
	r := f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test","captchaToken":"good"}`, nil)
	if r.status != http.StatusOK {
		t.Fatalf("budget spent by refused requests: %d %s", r.status, r.body)
	}
}

func TestCaptchaConfigValidation(t *testing.T) {
	for name, cc := range map[string]*theauth.CaptchaConfig{
		"no verifier":      {},
		"unknown endpoint": {Verifier: &captchaSpy{}, Endpoints: []string{"signin"}},
		"unknown action":   {Verifier: &captchaSpy{}, Actions: map[string]string{"signin": "x"}},
		"negative timeout": {Verifier: &captchaSpy{}, Timeout: -1},
		"negative token":   {Verifier: &captchaSpy{}, MaxTokenBytes: -1},
		"negative body":    {Verifier: &captchaSpy{}, MaxBodyBytes: -1},
	} {
		if _, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost", Captcha: cc}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCaptchaActionOverride(t *testing.T) {
	spy := &captchaSpy{}
	f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: spy, Actions: map[string]string{theauth.CaptchaMagicLink: "login", theauth.CaptchaSignIn: ""}})
	f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test","captchaToken":"good"}`, nil)
	f.do(t, http.MethodPost, "/auth/email-password/signin", `{"email":"sn@example.test","password":"`+snPassword+`","captchaToken":"good"}`, nil)
	got := spy.calls()
	if len(got) != 2 || got[0].Action != "login" || got[1].Action != "" {
		t.Fatalf("actions %+v", got)
	}
}

type rewriteTo struct {
	target *url.URL
	asked  *string
}

func (r rewriteTo) RoundTrip(req *http.Request) (*http.Response, error) {
	*r.asked = req.URL.String()
	clone := req.Clone(req.Context())
	clone.URL.Scheme, clone.URL.Host, clone.Host = r.target.Scheme, r.target.Host, r.target.Host
	return http.DefaultTransport.RoundTrip(clone)
}

func TestCaptchaProviders(t *testing.T) {
	const secret, token = "sk-very-secret", "client-token"
	providers := []struct {
		name, url     string
		build         func(*http.Client) (theauth.CaptchaVerifier, error)
		action, score bool
	}{
		{"turnstile", "https://challenges.cloudflare.com/turnstile/v0/siteverify", func(c *http.Client) (theauth.CaptchaVerifier, error) {
			return theauth.NewTurnstileVerifier(secret, c)
		}, true, false},
		{"hcaptcha", "https://api.hcaptcha.com/siteverify", func(c *http.Client) (theauth.CaptchaVerifier, error) {
			return theauth.NewHCaptchaVerifier(secret, c)
		}, false, false},
		{"recaptcha", "https://www.google.com/recaptcha/api/siteverify", func(c *http.Client) (theauth.CaptchaVerifier, error) {
			return theauth.NewRecaptchaVerifier(secret, 0.7, c)
		}, true, true},
	}
	const good = `{"success":true,"hostname":"app.example.com","action":"sign_in","score":0.9}`
	for _, p := range providers {
		cases := []struct {
			name, body string
			status     int
			ok, outage bool
		}{
			{"success", good, 200, true, false},
			{"failure", `{"success":false,"error-codes":["invalid-input-response"]}`, 200, false, false},
			{"wrong hostname", strings.Replace(good, "app.example.com", "evil.example.com", 1), 200, false, false},
			{"wrong action", strings.Replace(good, "sign_in", "sign_up", 1), 200, !p.action, false},
			{"low score", strings.Replace(good, "0.9", "0.5", 1), 200, !p.score, false},
			{"no score", strings.Replace(good, `,"score":0.9`, "", 1), 200, !p.score, false},
			{"server error", `oops`, 502, false, true},
			{"throttled", `{}`, 429, false, false},
			{"client error", good, 400, false, false},
			{"redirect", good, 307, false, false},
			{"not json", `<html>`, 200, false, true},
		}
		for _, tc := range cases {
			var form url.Values
			var ct, method, asked string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				form, ct, method = r.PostForm, r.Header.Get("Content-Type"), r.Method
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			target, _ := url.Parse(srv.URL)
			v, err := p.build(&http.Client{Transport: rewriteTo{target, &asked}})
			if err != nil {
				t.Fatal(err)
			}
			err = v.Verify(context.Background(), theauth.CaptchaInput{Token: token, RemoteIP: "203.0.113.7", Action: "sign_in", Hostname: "app.example.com"})
			srv.Close()
			if (err == nil) != tc.ok || errors.Is(err, theauth.ErrCaptchaUnavailable) != tc.outage {
				t.Errorf("%s %s: %v", p.name, tc.name, err)
			}
			if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), token)) {
				t.Errorf("%s %s leaks: %v", p.name, tc.name, err)
			}
			if asked != p.url || method != http.MethodPost || ct != "application/x-www-form-urlencoded" ||
				form.Get("secret") != secret || form.Get("response") != token || form.Get("remoteip") != "203.0.113.7" {
				t.Errorf("%s %s: %s %s %s %v", p.name, tc.name, method, asked, ct, form)
			}
		}
		if s := fmt.Sprintf("%v %+v", mustVerifier(t, p.build), mustVerifier(t, p.build)); strings.Contains(s, secret) {
			t.Errorf("%s prints its secret", p.name)
		}
	}
	for name, err := range map[string]error{
		"turnstile": second(theauth.NewTurnstileVerifier("", nil)),
		"hcaptcha":  second(theauth.NewHCaptchaVerifier("", nil)),
		"recaptcha": second(theauth.NewRecaptchaVerifier("", 0, nil)),
		"score":     second(theauth.NewRecaptchaVerifier("s", 1.5, nil)),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustVerifier(t *testing.T, build func(*http.Client) (theauth.CaptchaVerifier, error)) theauth.CaptchaVerifier {
	t.Helper()
	v, err := build(nil)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func second(_ theauth.CaptchaVerifier, err error) error { return err }
