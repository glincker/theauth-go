package theauth_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// Persistent sessions: sign-ins that send "remember": true get a remember cookie, and
// POST /auth/session/refresh trades it for a new session when the short session ends.
func Example_persistentSessions() {
	secret := []byte(os.Getenv("THEAUTH_REMEMBER_SECRET"))
	if len(secret) < 32 {
		// Example only: production reads a shared 32+ byte secret from the environment.
		secret = []byte("example-remember-secret-32-bytes!")
	}
	a, err := theauth.New(theauth.Config{
		Storage:    memory.New(),
		BaseURL:    "https://app.example.com",
		SessionTTL: time.Hour,
		PersistentSessions: &theauth.PersistentSessionsConfig{
			Secret:           secret,
			IdleTimeout:      14 * 24 * time.Hour,
			AbsoluteLifetime: 60 * 24 * time.Hour,
			// Limits can only shorten: here social sign-ins are remembered for one day.
			Limits: func(_ context.Context, in theauth.RememberLimitsInput) theauth.RememberLimits {
				if in.Method == "oauth" {
					return theauth.RememberLimits{AbsoluteLifetime: 24 * time.Hour}
				}
				return theauth.RememberLimits{}
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r)
	// A server-rendered page gate refreshes from the remember cookie when the session is gone.
	r.Get("/app", func(w http.ResponseWriter, req *http.Request) {
		if _, _, err := a.RefreshFromRequest(w, req); err != nil {
			http.Redirect(w, req, "/login", http.StatusSeeOther)
			return
		}
		_, _ = w.Write([]byte("signed in"))
	})
	fmt.Println("mounted")
	// Output: mounted
}
