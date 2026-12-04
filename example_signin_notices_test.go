package theauth_test

import (
	"context"
	"fmt"
	"log"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// Sign-in notices: a sign-in from a new browser and security changes reach the user, and the
// "this was not me" link in a sign-in notice signs every session out.
func Example_signinNotices() {
	a, err := theauth.New(theauth.Config{
		Storage:       memory.New(),
		BaseURL:       "https://app.example.com",
		EncryptionKey: []byte("example-encryption-key-32-bytes!"), // read it from a secret store
		SigninNotices: &theauth.SigninNoticesConfig{
			// Without Notify a plain text mail goes through Config.EmailSender.
			Notify: func(_ context.Context, n theauth.SigninNotice) error {
				// Look the user up by n.UserID and send n.Kind with n.ReportURL. Do not log the URL.
				return nil
			},
		},
		LifecycleHooks: &theauth.LifecycleHooks{
			OnReportedNotMe: func(_ context.Context, u *theauth.User, r theauth.SigninReport) error {
				// Force a password change here, or alert your security team.
				return nil
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r) // adds GET and POST /auth/signin-notices/report
	fmt.Println("mounted")
	// Output: mounted
}
