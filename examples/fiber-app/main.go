// Command fiber-app runs theauth inside a Fiber v2 app through the Fiber adapter:
// magic link sign-in, sessions and one protected route. Storage is in memory.
package main

import (
	"log"
	"log/slog"
	"os"

	theauthfiber "github.com/glincker/theauth-go/adapters/fiber"
	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/email"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/gofiber/fiber/v2"
)

func main() {
	baseURL := envOr("BASE_URL", "http://localhost:8085")
	addr := envOr("ADDR", ":8085")

	// email.Noop prints the mail, magic link included, to the log. Local use only.
	app, closeAuth, err := newApp(baseURL, email.Noop{})
	if err != nil {
		log.Fatal(err)
	}
	defer closeAuth()

	slog.Info("listening", "addr", addr, "baseURL", baseURL)
	if err := app.Listen(addr); err != nil {
		log.Fatal(err)
	}
}

func newApp(baseURL string, sender email.Sender) (*fiber.App, func(), error) {
	a, err := theauth.New(theauth.Config{
		Storage:      memory.New(),
		BaseURL:      baseURL,
		EmailSender:  sender,
		SecureCookie: false, // plain http on localhost
	})
	if err != nil {
		return nil, nil, err
	}

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	theauthfiber.Mount(a, app, "") // /auth, /oauth and /.well-known
	app.Get("/me", theauthfiber.RequireAuth(a), func(c *fiber.Ctx) error {
		u, _ := theauthfiber.User(c)
		return c.SendString("hello, " + u.Email)
	})
	return app, a.Close, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
