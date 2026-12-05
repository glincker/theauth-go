// Command passkeys-mfa runs passkey registration and login next to password sign-in
// with a TOTP step-up, on the /auth/* routes and one demo page. Storage is in memory.
package main

import (
	"crypto/rand"
	_ "embed"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strconv"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

//go:embed index.html
var indexPage []byte

func main() {
	addr := envOr("ADDR", ":8080")
	rpid := envOr("RPID", "localhost")
	origin := envOr("ORIGIN", "http://localhost:8080")

	// A fresh key per run: TOTP secrets do not outlive the in-memory store anyway.
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	// 0 keeps the library default.
	perIP, err := strconv.Atoi(envOr("RATE_LIMIT_PER_IP", "0"))
	if err != nil {
		log.Fatal(err)
	}
	h, closeAuth, err := newHandler(origin, rpid, key, perIP)
	if err != nil {
		log.Fatal(err)
	}
	defer closeAuth()

	slog.Info("listening", "addr", addr, "origin", origin, "rpid", rpid)
	if err := http.ListenAndServe(addr, h); err != nil {
		log.Fatal(err)
	}
}

// newHandler serves origin, the URL the browser shows. rpid is its registrable domain.
func newHandler(origin, rpid string, key []byte, perIP int) (http.Handler, func(), error) {
	a, err := theauth.New(theauth.Config{
		Storage:        memory.New(),
		BaseURL:        origin,
		SecureCookie:   false, // plain http on localhost
		EncryptionKey:  key,
		RateLimitPerIP: perIP,
		TOTP:           &theauth.TOTPConfig{Issuer: "theauth example"},
		WebAuthn: &theauth.WebAuthnConfig{
			RPID:          rpid,
			RPDisplayName: "theauth example",
			RPOrigins:     []string{origin},
		},
	})
	if err != nil {
		return nil, nil, err
	}

	r := chi.NewRouter()
	a.Mount(r)
	r.Get("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexPage)
	})
	r.With(a.RequireAuth()).Get("/me", func(w http.ResponseWriter, r *http.Request) {
		u, _ := theauth.UserFromContext(r.Context())
		_, _ = w.Write([]byte("hello, " + u.Email))
	})
	return r, a.Close, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
