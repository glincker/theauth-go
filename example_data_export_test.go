package theauth_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// Data export: users download what is stored about them, with the application's own data added.
func Example_dataExport() {
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store,
		BaseURL: "https://app.example.com",
		DataExport: &theauth.DataExportConfig{
			Extra: func(context.Context, theauth.ULID) (map[string]any, error) {
				return map[string]any{"plan": "pro"}, nil
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r) // adds GET /auth/me/export

	ctx := context.Background()
	u, err := store.CreateUser(ctx, theauth.User{ID: ulid.New(), Email: "ada@example.com", CreatedAt: time.Now()})
	if err != nil {
		log.Fatal(err)
	}
	out, err := a.ExportUserData(ctx, u.ID) // check who is asking before you call this
	if err != nil {
		log.Fatal(err)
	}
	profile := out.Sections[theauth.DataExportSectionProfile].(theauth.DataExportProfile)
	fmt.Println(out.Version, profile.Email, out.Sections[theauth.DataExportSectionExtra])
	// Output: 1 ada@example.com map[plan:pro]
}
