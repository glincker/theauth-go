// Command stdlib-app runs theauth behind a plain net/http.ServeMux: magic link and
// email and password sign-in, sessions and one protected route. Storage is in memory.
package main

import (
	"log"
	"log/slog"
	"net/http"
	"os"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/email"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func main() {
	baseURL := envOr("BASE_URL", "http://localhost:8083")
	addr := envOr("ADDR", ":8083")

	// email.Noop prints the mail, magic link included, to the log. Local use only.
	h, closeAuth, err := newHandler(baseURL, email.Noop{})
	if err != nil {
		log.Fatal(err)
	}
	defer closeAuth()

	slog.Info("listening", "addr", addr, "baseURL", baseURL)
	if err := http.ListenAndServe(addr, h); err != nil {
		log.Fatal(err)
	}
}

func newHandler(baseURL string, sender email.Sender) (http.Handler, func(), error) {
	a, err := theauth.New(theauth.Config{
		Storage:      memory.New(),
		BaseURL:      baseURL,
		EmailSender:  sender,
		SecureCookie: false, // plain http on localhost
	})
	if err != nil {
		return nil, nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", a.Handler())
	mux.Handle("GET /me", a.RequireAuth()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := theauth.UserFromContext(r.Context())
		_, _ = w.Write([]byte("hello, " + u.Email))
	})))
	return mux, a.Close, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
