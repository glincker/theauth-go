package main

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

type mailbox chan string

func (m mailbox) Send(_ context.Context, _, _, body string) error {
	m <- body
	return nil
}

func TestMagicLinkSignInReachesProtectedRoute(t *testing.T) {
	mail := make(mailbox, 1)
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()
	store, err := newStorage(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	h, closeAuth, err := newHandler(base, store, mail)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h
	srv.Start()
	t.Cleanup(func() { srv.Close(); closeAuth() })

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(url string) (int, string) {
		t.Helper()
		res, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}

	if code, _ := get(base + "/me"); code != http.StatusUnauthorized {
		t.Fatalf("anonymous /me = %d, want 401", code)
	}
	res, err := client.Post(base+"/auth/magic-link", "application/json", strings.NewReader(`{"email":"you@example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("request magic link = %d", res.StatusCode)
	}

	var link string
	select {
	case body := <-mail:
		link = regexp.MustCompile(`http://\S+/magic-link/verify\?token=[A-Za-z0-9_=-]+`).FindString(body)
	case <-time.After(5 * time.Second):
		t.Fatal("no mail sent")
	}
	if link == "" {
		t.Fatal("no verify link in the mail")
	}
	if code, body := get(link); code >= http.StatusBadRequest {
		t.Fatalf("verify = %d %s", code, body)
	}
	if code, body := get(base + "/me"); code != http.StatusOK || body != "hello, you@example.com" {
		t.Fatalf("/me = %d %q", code, body)
	}
}
