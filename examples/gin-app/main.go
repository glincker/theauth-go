// Command gin-app runs theauth inside a Gin app through the Gin adapter: magic link
// sign-in, sessions and one protected route. Storage is in memory.
package main

import (
	"log"
	"log/slog"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	theauthgin "github.com/glincker/theauth-go/adapters/gin"
	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/email"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func main() {
	baseURL := envOr("BASE_URL", "http://localhost:8081")
	addr := envOr("ADDR", ":8081")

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

	r := gin.New()
	r.Use(gin.Recovery())
	theauthgin.Mount(a, r, "") // /auth, /oauth and /.well-known
	r.GET("/me", theauthgin.RequireAuth(a), func(c *gin.Context) {
		u, _ := theauthgin.User(c)
		c.String(http.StatusOK, "hello, "+u.Email)
	})
	return r, a.Close, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
