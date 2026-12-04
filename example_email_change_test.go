package theauth_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// Email change: users move their account to a new address after confirming it from that mailbox,
// and the previous address can take it back for a while.
func Example_emailChange() {
	a, err := theauth.New(theauth.Config{
		Storage:      memory.New(),
		BaseURL:      "https://app.example.com",
		AccountState: true, // an undo then forces a password reset
		EmailChange: &theauth.EmailChangeConfig{
			Allow: func(_ context.Context, u *theauth.User) error {
				if u.EmailVerifiedAt == nil {
					return errors.New("verify your current address first")
				}
				return nil
			},
		},
		// Set EmailSender: the default sender only logs, links included.
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r) // adds POST /auth/email/change and the confirm and undo pages

	_, err = a.ConfirmEmailChange(context.Background(), "not-a-live-token")
	var te *theauth.TheAuthError
	fmt.Println(errors.As(err, &te) && te.Code == theauth.CodeEmailChangeInvalid)
	// Output: true
}
