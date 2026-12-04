// Command provider is a throwaway OpenID Provider for self-run OpenID Foundation conformance tests.
// It keeps everything in memory, uses a self-signed certificate and must never be deployed.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	oklog "github.com/oklog/ulid/v2"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

const (
	userEmail = "conformance@example.com"
	loginPath = "/login"
)

type options struct {
	addr, issuer, suiteBase, alias, configOut string
	pkceShim                                  bool
}

func main() {
	var o options
	flag.StringVar(&o.addr, "addr", ":9443", "listen address")
	flag.StringVar(&o.issuer, "issuer", "https://op:9443", "issuer URL")
	flag.StringVar(&o.suiteBase, "suite", "https://localhost.emobix.co.uk:8443", "conformance suite base URL")
	flag.StringVar(&o.alias, "alias", "theauth-oidf", "suite test alias")
	flag.StringVar(&o.configOut, "config-out", "oidf.json", "where to write the suite test configuration")
	flag.BoolVar(&o.pkceShim, "pkce-shim", false, "inject PKCE for clients that send none (results are then not Basic OP evidence)")
	flag.Parse()
	if err := run(o); err != nil {
		slog.Error("conformance provider failed", "err", err)
		os.Exit(1)
	}
}

func run(o options) error {
	handler, cfg, closeFn, err := build(context.Background(), o)
	if err != nil {
		return err
	}
	defer closeFn()
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	// The file holds throwaway client secrets that die with this process.
	if err := os.WriteFile(o.configOut, raw, 0o600); err != nil {
		return err
	}
	u, err := url.Parse(o.issuer)
	if err != nil {
		return err
	}
	cert, err := selfSigned(u.Hostname())
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              o.addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	slog.Info("conformance provider listening", "addr", o.addr, "issuer", o.issuer, "pkce_shim", o.pkceShim)
	return srv.ListenAndServeTLS("", "")
}

// build wires the provider and returns its handler plus the suite configuration for it.
func build(ctx context.Context, o options) (http.Handler, map[string]any, func(), error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, nil, err
	}
	password, err := crypto.NewToken()
	if err != nil {
		return nil, nil, nil, err
	}
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage:       store,
		BaseURL:       o.issuer,
		EncryptionKey: key,
		// The suite signs in from one address many times within a minute.
		RateLimitPerIP:    10000,
		RateLimitPerEmail: 10000,
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer: o.issuer,
			// OpenID Connect Discovery requires RS256 for ID tokens.
			SigningAlg:   "RS256",
			Resources:    []theauth.ProtectedResource{{Identifier: o.issuer + "/api", Scopes: []string{"offline_access"}}},
			LoginURL:     loginPath,
			ClientCompat: theauth.ClientCompatConfig{OptionalResource: true},
			OIDC:         &theauth.OIDCConfig{},
			// Lets a replayed code revoke the access token already issued from it (RFC 6749 4.1.2).
			AccessTokenRevocation: true,
			// Advertised so a client asking for an acr asks for one a password session meets.
			ACRValues: map[string]string{"pwd": "urn:theauth:acr:1fa"},
		},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	closeFn := a.Close

	now := time.Now()
	if _, err := store.CreateUser(ctx, theauth.User{
		ID: theauth.ULID(oklog.Make()), Email: userEmail, EmailVerifiedAt: &now,
		Name: "Conformance User", GivenName: "Conformance", FamilyName: "User",
		AvatarURL: o.issuer + "/avatar.png", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		closeFn()
		return nil, nil, nil, err
	}
	if err := a.ResetPasswordAdmin(ctx, userEmail, password); err != nil {
		closeFn()
		return nil, nil, nil, err
	}

	callback := o.suiteBase + "/test/a/" + o.alias + "/callback"
	cfg := map[string]any{
		"alias":       o.alias,
		"description": "theauth-go self-run",
		"server":      map[string]any{"discoveryUrl": o.issuer + "/.well-known/openid-configuration"},
		"browser":     browserSteps(o.issuer, o.suiteBase, password),
	}
	for _, c := range []struct{ key, method string }{
		{"client", theauth.ClientAuthSecretBasic},
		{"client2", theauth.ClientAuthSecretBasic},
		{"client_secret_post", theauth.ClientAuthSecretPost},
	} {
		reg, err := a.RegisterClient(ctx, theauth.ClientRegistrationRequest{
			ClientName:              "oidf " + c.key,
			RedirectURIs:            []string{callback, callback + "?dummy1=lorem&dummy2=ipsum"},
			TokenEndpointAuthMethod: c.method,
		}, false)
		if err != nil {
			closeFn()
			return nil, nil, nil, fmt.Errorf("register %s: %w", c.key, err)
		}
		cfg[c.key] = map[string]any{"client_id": reg.ClientID, "client_secret": reg.ClientSecret}
	}

	r := chi.NewRouter()
	a.Mount(r)
	r.Get(loginPath, loginForm)
	r.Post(loginPath, loginSubmit(r, o.issuer))
	var h http.Handler = r
	if o.pkceShim {
		h, err = pkceShim(h)
		if err != nil {
			closeFn()
			return nil, nil, nil, err
		}
	}
	return h, cfg, closeFn, nil
}

// browserSteps tells the suite's headless browser how to get through the login page.
func browserSteps(issuer, suiteBase, password string) []any {
	return []any{map[string]any{
		"match": issuer + "/oauth/authorize*",
		"tasks": []any{
			map[string]any{
				"task": "Login", "optional": true, "match": issuer + loginPath + "*",
				"commands": []any{
					[]any{"wait", "xpath", "//*", 10, "Sign in", "update-image-placeholder-optional"},
					[]any{"text", "name", "email", userEmail},
					[]any{"text", "name", "password", password},
					[]any{"click", "id", "submit"},
				},
			},
			map[string]any{
				"task": "Error page", "optional": true, "match": issuer + "/oauth/authorize*",
				"commands": []any{[]any{"wait", "xpath", "//*", 10, "error", "update-image-placeholder-optional"}},
			},
			map[string]any{
				"task": "Verify Complete", "optional": true, // Anchored on the suite host: the authorize URL carries the callback in its query.
				"match":    suiteBase + "/test/*",
				"commands": []any{[]any{"wait", "id", "submission_complete", 10}},
			},
		},
	}}
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in</title></head><body>
<h1>Sign in</h1>
<form method="post" action="/login">
<input type="hidden" name="next" value="{{.}}">
<label>Email <input type="text" name="email" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit" id="submit">Sign in</button>
</form></body></html>`))

func loginForm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := loginPage.Execute(w, localPath(r.URL.Query().Get("next"))); err != nil {
		slog.Error("render login page", "err", err)
	}
}

// loginSubmit replays the form against the real sign-in endpoint, so the session is issued the
// same way a production host gets it.
func loginSubmit(api http.Handler, origin string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
		body, err := json.Marshal(map[string]string{"email": r.PostFormValue("email"), "password": r.PostFormValue("password")})
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req := httptest.NewRequest(http.MethodPost, origin+"/auth/email-password/signin", bytes.NewReader(body)).WithContext(r.Context())
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.RemoteAddr = r.RemoteAddr
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			http.Error(w, "sign in failed", http.StatusUnauthorized)
			return
		}
		for _, c := range rec.Result().Cookies() {
			c.Secure = true // the harness only serves TLS
			http.SetCookie(w, c)
		}
		http.Redirect(w, r, localPath(r.PostFormValue("next")), http.StatusSeeOther)
	}
}

// localPath keeps the post-login redirect on this origin.
func localPath(next string) string {
	if len(next) == 0 || next[0] != '/' || (len(next) > 1 && (next[1] == '/' || next[1] == '\\')) || strings.Contains(next, `\`) {
		return "/"
	}
	return next
}

// pkceShim adds PKCE on behalf of clients that send none. theauth requires S256 (OAuth 2.1), while
// the OIDF Basic OP modules send no challenge, so this exposes the behaviour behind that rule.
func pkceShim(next http.Handler) (http.Handler, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/authorize":
			q := r.URL.Query()
			if r.Method == http.MethodGet && q.Get("client_id") != "" && q.Get("code_challenge") == "" {
				q.Set("code_challenge", crypto.CodeChallenge(verifier))
				q.Set("code_challenge_method", "S256")
				r.URL.RawQuery = q.Encode()
			}
		case "/oauth/token":
			if err := r.ParseForm(); err == nil && r.PostForm.Get("grant_type") == "authorization_code" && r.PostForm.Get("code_verifier") == "" {
				r.PostForm.Set("code_verifier", verifier)
				r.Form.Set("code_verifier", verifier)
			}
		}
		next.ServeHTTP(w, r)
	}), nil
}

func selfSigned(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
