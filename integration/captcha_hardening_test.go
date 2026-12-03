package integration

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/glincker/theauth-go/v2"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Anyone can spend a site's provider quota, so a throttled provider must not switch captcha off.
func TestCaptchaThrottledProviderNeverFailsOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var asked string
	v, err := theauth.NewTurnstileVerifier("secret", &http.Client{Transport: rewriteTo{target, &asked}})
	if err != nil {
		t.Fatal(err)
	}
	f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: v, FailOpen: true})
	r := f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test"}`, map[string]string{"X-Captcha-Token": "t"})
	ecCode(t, r, http.StatusBadRequest, theauth.CodeCaptchaFailed)
}

func TestCaptchaBypassIsLoggedAsError(t *testing.T) {
	logs := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: &captchaSpy{fail: theauth.ErrCaptchaUnavailable}, FailOpen: true})
	r := f.do(t, http.MethodPost, "/auth/magic-link", `{"email":"sn@example.test"}`, map[string]string{"X-Captcha-Token": "t"})
	if r.status != http.StatusOK {
		t.Fatalf("fail open: %d %s", r.status, r.body)
	}
	if got := logs.String(); !strings.Contains(got, "failing open") || !strings.Contains(got, "level=ERROR") {
		t.Fatalf("no error level record of the bypass: %q", got)
	}
}
