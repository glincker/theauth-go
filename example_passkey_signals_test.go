package theauth_test

import (
	"context"
	"fmt"
	"log"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// Passkey signals: what a page hands to the WebAuthn Signal API so a password manager drops
// deleted passkeys and shows the current name.
func Example_passkeySignals() {
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store,
		BaseURL: "https://example.com",
		WebAuthn: &theauth.WebAuthnConfig{
			RPID: "example.com", RPDisplayName: "Example", RPOrigins: []string{"https://example.com"},
			// Accept automatic passkey upgrades shortly after a password sign-in.
			AllowConditionalCreate: true,
			// Answer passkey delete and rename with the signal object.
			SignalsInResponses: true,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	ctx := context.Background()
	user, err := a.CreateUser(ctx, theauth.CreateUserInput{Email: "ada@example.com", Name: "Ada"})
	if err != nil {
		log.Fatal(err)
	}
	s, err := a.PasskeySignals(ctx, user.ID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(s.RPID, s.DisplayName, len(s.AllAcceptedCredentialIDs))
	// Output: example.com Ada 0
}
