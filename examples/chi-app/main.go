// Command chi-app mounts theauth on a chi router with magic link sign-in. Storage is
// in memory, or Postgres when DATABASE_URL is set.
package main

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/email"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/glincker/theauth-go/v2/storage/postgres"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const index = `<!doctype html><title>theauth chi example</title>
<h1>theauth chi example</h1>
<p>POST {"email":"you@example.com"} to /auth/magic-link, open the link printed in the log, then visit /me.</p>`

func main() {
	baseURL := envOr("BASE_URL", "http://localhost:8080")
	addr := envOr("ADDR", ":8080")

	storage, err := newStorage(context.Background(), os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	// email.Noop prints the mail, magic link included, to the log. Local use only.
	h, closeAuth, err := newHandler(baseURL, storage, email.Noop{})
	if err != nil {
		log.Fatal(err)
	}
	defer closeAuth()

	slog.Info("listening", "addr", addr, "baseURL", baseURL)
	if err := http.ListenAndServe(addr, h); err != nil {
		log.Fatal(err)
	}
}

func newHandler(baseURL string, storage theauth.Storage, sender email.Sender) (http.Handler, func(), error) {
	a, err := theauth.New(theauth.Config{
		Storage:      storage,
		BaseURL:      baseURL,
		EmailSender:  sender,
		SecureCookie: false, // plain http on localhost
	})
	if err != nil {
		return nil, nil, err
	}

	r := chi.NewRouter()
	a.Mount(r)
	r.Get("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(index))
	})
	r.With(a.RequireAuth()).Get("/me", func(w http.ResponseWriter, r *http.Request) {
		u, _ := theauth.UserFromContext(r.Context())
		_, _ = w.Write([]byte("hello, " + u.Email))
	})
	return r, a.Close, nil
}

// newStorage returns in-memory storage, or a migrated Postgres store when dbURL is set.
func newStorage(ctx context.Context, dbURL string) (theauth.Storage, error) {
	if dbURL == "" {
		return memory.New(), nil
	}
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return nil, err
	}
	if err := postgres.Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return postgres.New(pool), nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
