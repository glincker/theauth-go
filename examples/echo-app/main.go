// Command echo-app runs theauth inside a Echo app through the Echo adapter: magic link
// sign-in, sessions and one protected route. Storage is in memory.
package main

import (
	"log"
	"log/slog"
	"net/http"
	"os"

	theauthecho "github.com/glincker/theauth-go/adapters/echo"
	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/email"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/labstack/echo/v4"
)

func main() {
	baseURL := envOr("BASE_URL", "http://localhost:8082")
	addr := envOr("ADDR", ":8082")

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

	e := echo.New()
	e.HideBanner = true
	theauthecho.Mount(a, e, "") // /auth, /oauth and /.well-known
	e.GET("/me", func(c echo.Context) error {
		u, _ := theauthecho.User(c)
		return c.String(http.StatusOK, "hello, "+u.Email)
	}, theauthecho.RequireAuth(a))
	return e, a.Close, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
