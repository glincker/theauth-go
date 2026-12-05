package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

const (
	origin = "http://localhost:8080"
	rpid   = "localhost"
	creds  = `{"email":"demo@example.com","password":"twelve-chars-min"}`
)

type browser struct {
	t    *testing.T
	base string
	c    *http.Client
}

func (b browser) do(method, path, body string, want int) []byte {
	b.t.Helper()
	req, err := http.NewRequest(method, b.base+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, _ := io.ReadAll(res.Body)
	if res.StatusCode != want {
		b.t.Fatalf("%s %s = %d %s, want %d", method, path, res.StatusCode, bytes.TrimSpace(out), want)
	}
	return out
}

func newBrowser(t *testing.T, base string) browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return browser{t: t, base: base, c: &http.Client{Jar: jar, Timeout: 10 * time.Second}}
}

type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

func decode[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode %q: %v", b, err)
	}
	return v
}

func TestPasskeyAndTOTPStepUp(t *testing.T) {
	h, closeAuth, err := newHandler(origin, rpid, bytes.Repeat([]byte{7}, 32), 100)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(func() { srv.Close(); closeAuth() })

	b := newBrowser(t, srv.URL)
	b.do(http.MethodGet, "/", "", http.StatusOK)
	b.do(http.MethodPost, "/auth/email-password/signup", creds, http.StatusCreated)

	key := newSoftAuthenticator(t, rpid, origin)
	reg := decode[options](t, b.do(http.MethodPost, "/auth/webauthn/register/begin", "", http.StatusOK))
	b.do(http.MethodPost, "/auth/webauthn/register/finish?name=laptop", string(key.register(t, reg.PublicKey.Challenge)), http.StatusCreated)

	handle, err := base64.RawURLEncoding.DecodeString(reg.PublicKey.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	pk := newBrowser(t, srv.URL)
	login := decode[options](t, pk.do(http.MethodPost, "/auth/webauthn/login/begin", "", http.StatusOK))
	pk.do(http.MethodPost, "/auth/webauthn/login/finish", string(key.assert(t, login.PublicKey.Challenge, handle)), http.StatusOK)
	pk.do(http.MethodGet, "/me", "", http.StatusOK)

	enr := decode[struct {
		EnrollmentID string `json:"enrollmentId"`
		Secret       string `json:"secret"`
	}](t, b.do(http.MethodPost, "/auth/totp/enroll/begin", "", http.StatusOK))
	code, err := totp.GenerateCode(enr.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.do(http.MethodPost, "/auth/totp/enroll/finish", `{"enrollmentId":"`+enr.EnrollmentID+`","code":"`+code+`"}`, http.StatusOK)

	pw := newBrowser(t, srv.URL)
	if out := pw.do(http.MethodPost, "/auth/email-password/signin", creds, http.StatusOK); !bytes.Contains(out, []byte("totp_required")) {
		t.Fatalf("signin = %s, want totp_required", out)
	}
	pw.do(http.MethodGet, "/me", "", http.StatusUnauthorized) // still pending
	// The next time step, since the enrollment spent the current one.
	next, err := totp.GenerateCode(enr.Secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	pw.do(http.MethodPost, "/auth/totp/verify", `{"code":"`+next+`"}`, http.StatusOK)
	pw.do(http.MethodGet, "/me", "", http.StatusOK)
}
