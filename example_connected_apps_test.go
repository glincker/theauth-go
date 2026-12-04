package theauth_test

import (
	"context"
	"fmt"
	"log"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// Connected apps: users list the OAuth clients they authorized and revoke them, over
// GET and DELETE /auth/account/connected-apps or from Go.
func Example_connectedApps() {
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store,
		BaseURL: "https://app.example.com",
		// Example only: production reads a random 32 byte key from the environment.
		EncryptionKey: []byte("example-encryption-key-32-bytes!"),
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer: "https://app.example.com",
			Resources: []theauth.ProtectedResource{
				{Identifier: "https://app.example.com/mcp", Scopes: []string{"files.read"}},
			},
			// Lets revocation recall access tokens from resource servers that introspect.
			AccessTokenRevocation: true,
			// Without a consent handler a revoked app reconnects silently.
			ConsentHandler: func(_ context.Context, _ theauth.ConsentRequest) (theauth.ConsentDecision, error) {
				return theauth.ConsentDecision{Action: theauth.ConsentInteract, RedirectToConsentURL: "/consent"}, nil
			},
		},
		ConnectedApps: &theauth.ConnectedAppsConfig{
			OnRevoked: func(_ context.Context, ev theauth.ConnectedAppRevoked) {
				// Forget any consent decision you stored for ev.UserID and ev.ClientID.
				_ = ev
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r)

	ctx := context.Background()
	user, err := store.CreateUser(ctx, theauth.User{ID: theauth.ULID{1}, Email: "a@example.com"})
	if err != nil {
		log.Fatal(err)
	}
	list, err := a.ListConnectedApps(ctx, user.ID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(list.Apps), list.Truncated)
	_, err = a.RevokeConnectedApp(ctx, user.ID, "client-unknown")
	fmt.Println(err)
	// Output:
	// 0 false
	// theauth: connected app not found
}
