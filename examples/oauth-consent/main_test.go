package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

type browser struct {
	t    *testing.T
	base string
	c    *http.Client
}

func (b browser) send(req *http.Request) (int, string, string) {
	b.t.Helper()
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Location"), string(body)
}

func (b browser) get(path string) (int, string, string) {
	b.t.Helper()
	if !strings.HasPrefix(path, "http") {
		path = b.base + path
	}
	req, err := http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	return b.send(req)
}

func (b browser) post(path, contentType, body, origin string) (int, string, string) {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.base+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return b.send(req)
}

func start(t *testing.T) browser {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()
	a, err := newApp(context.Background(), base, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = a.handler
	srv.Start()
	t.Cleanup(func() { srv.Close(); a.close() })
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := browser{t: t, base: base, c: &http.Client{Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if code, _, body := b.post("/auth/email-password/signup", "application/json",
		`{"email":"alice@example.com","password":"twelve-chars-min"}`, ""); code != http.StatusCreated {
		t.Fatalf("signup = %d %s", code, body)
	}
	return b
}

// consent walks /start to the consent page and returns the ticket on it.
func (b browser) consent() string {
	b.t.Helper()
	_, authorize, _ := b.get("/start")
	code, page, body := b.get(authorize)
	if code != http.StatusFound || !strings.HasPrefix(page, "/consent") {
		b.t.Fatalf("authorize = %d %q %s", code, page, body)
	}
	code, _, body = b.get(page)
	m := regexp.MustCompile(`name="consent_ticket" value="([^"]+)"`).FindStringSubmatch(body)
	if code != http.StatusOK || m == nil || !strings.Contains(body, "Demo file client") {
		b.t.Fatalf("consent page = %d %s", code, body)
	}
	return m[1]
}

func TestUserNarrowsTheGrant(t *testing.T) {
	b := start(t)
	form := url.Values{"consent_ticket": {b.consent()}, "decision": {"allow"}, "scope": {"files.read"}}.Encode()
	const formType = "application/x-www-form-urlencoded"

	if code, _, _ := b.post("/consent", formType, form, "https://evil.example"); code != http.StatusForbidden {
		t.Fatalf("cross-origin post = %d, want 403", code)
	}
	code, callback, body := b.post("/consent", formType, form, b.base)
	if code != http.StatusFound {
		t.Fatalf("consent = %d %s", code, body)
	}
	code, _, body = b.get(callback)
	if code != http.StatusOK || !strings.Contains(body, `granted scope="files.read"`) {
		t.Fatalf("callback = %d %s", code, body)
	}
}

func TestDeny(t *testing.T) {
	b := start(t)
	form := url.Values{"consent_ticket": {b.consent()}, "decision": {"deny"}}.Encode()
	_, callback, _ := b.post("/consent", "application/x-www-form-urlencoded", form, b.base)
	if !strings.Contains(callback, "error=access_denied") {
		t.Fatalf("redirect = %q", callback)
	}
}
