// Command oauth-multi-provider signs users in with GitHub, Google, Microsoft or Discord,
// whichever have credentials set. Storage is in memory.
package main

import (
	"crypto/rand"
	"fmt"
	"html"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/provider/discord"
	"github.com/glincker/theauth-go/v2/provider/github"
	"github.com/glincker/theauth-go/v2/provider/google"
	"github.com/glincker/theauth-go/v2/provider/microsoft"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

func main() {
	baseURL := envOr("BASE_URL", "http://localhost:8084")
	addr := envOr("ADDR", ":8084")

	providers := configuredProviders()
	if len(providers) == 0 {
		slog.Warn("no provider configured: set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, or another pair")
	}
	h, closeAuth, err := newHandler(baseURL, loadKey(), providers)
	if err != nil {
		log.Fatal(err)
	}
	defer closeAuth()

	slog.Info("listening", "addr", addr, "baseURL", baseURL)
	if err := http.ListenAndServe(addr, h); err != nil {
		log.Fatal(err)
	}
}

// configuredProviders returns the providers whose client id and secret are both set.
func configuredProviders() []theauth.Provider {
	var out []theauth.Provider
	add := func(prefix string, build func(id, secret string) theauth.Provider) {
		id, secret := os.Getenv(prefix+"_CLIENT_ID"), os.Getenv(prefix+"_CLIENT_SECRET")
		if id != "" && secret != "" {
			out = append(out, build(id, secret))
		}
	}
	add("GITHUB", func(id, secret string) theauth.Provider {
		return github.New(github.Config{ClientID: id, ClientSecret: secret})
	})
	add("GOOGLE", func(id, secret string) theauth.Provider {
		return google.New(google.Config{ClientID: id, ClientSecret: secret})
	})
	add("MICROSOFT", func(id, secret string) theauth.Provider {
		return microsoft.New(microsoft.Config{ClientID: id, ClientSecret: secret, Tenant: envOr("MICROSOFT_TENANT", "common")})
	})
	add("DISCORD", func(id, secret string) theauth.Provider {
		return discord.New(discord.Config{ClientID: id, ClientSecret: secret})
	})
	return out
}

func newHandler(baseURL string, key []byte, providers []theauth.Provider) (http.Handler, func(), error) {
	a, err := theauth.New(theauth.Config{
		Storage:           memory.New(),
		BaseURL:           baseURL,
		EncryptionKey:     key, // encrypts provider tokens at rest
		PostLoginRedirect: "/me",
		SecureCookie:      false, // plain http on localhost
		Providers:         providers,
	})
	if err != nil {
		return nil, nil, err
	}

	r := chi.NewRouter()
	a.Mount(r)
	r.Get("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<h1>theauth multi provider example</h1><ul>")
		for _, p := range providers {
			name := html.EscapeString(p.Name())
			fmt.Fprintf(&b, `<li><a href="/auth/providers/%s/start">Sign in with %s</a></li>`, name, name)
		}
		b.WriteString("</ul>")
		_, _ = w.Write([]byte(b.String()))
	})
	r.With(a.RequireAuth()).Get("/me", func(w http.ResponseWriter, req *http.Request) {
		u, _ := theauth.UserFromContext(req.Context())
		_, _ = w.Write([]byte("hello, " + u.Email))
	})
	return r, a.Close, nil
}

// loadKey returns a fresh key per run. In production load it from a secrets manager.
func loadKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		log.Fatal(err)
	}
	return k
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
