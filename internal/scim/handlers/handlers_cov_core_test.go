package handlers_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/scim/handlers"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

var errBoom = errors.New("boom")

type faultStore struct {
	*memory.Store
	fail string
}

func (s *faultStore) OrganizationsByUser(ctx context.Context, id models.ULID) ([]models.Organization, error) {
	if s.fail == "orgs" {
		return nil, errBoom
	}
	return s.Store.OrganizationsByUser(ctx, id)
}

func (s *faultStore) RevokeAPITokensByOwner(ctx context.Context, id models.ULID, at time.Time) (int, error) {
	if s.fail == "tokens" {
		return 0, errBoom
	}
	return s.Store.RevokeAPITokensByOwner(ctx, id, at)
}

type scimFix struct {
	t          *testing.T
	store      *faultStore
	org, other models.ULID
	proven     bool
	proofErr   error
	disabled   []models.ULID
	srv        *httptest.Server
}

func newSCIMFix(t *testing.T) *scimFix {
	t.Helper()
	f := &scimFix{t: t, store: &faultStore{Store: memory.New()}, org: ulid.New(), other: ulid.New()}
	for i, id := range []models.ULID{f.org, f.other} {
		if _, err := f.store.InsertOrganization(context.Background(), models.Organization{ID: id, Name: "o", Slug: string(rune('a' + i))}); err != nil {
			t.Fatal(err)
		}
	}
	h := handlers.New(f.store, nil, handlers.Config{BaseURL: "http://x"}, nil,
		func(ctx context.Context, org, user models.ULID) error {
			return f.store.UpsertOrganizationMember(ctx, models.OrganizationMember{OrganizationID: org, UserID: user, Role: models.OrgRoleMember})
		}, nil, nil,
		func(context.Context) (models.ULID, bool) { return f.org, true }, nil,
	).WithEmailProof(func(context.Context, models.ULID, string) (bool, error) { return f.proven, f.proofErr }).
		WithDisabler(func(_ context.Context, id models.ULID) error { f.disabled = append(f.disabled, id); return nil })
	r := chi.NewRouter()
	h.Mount(r, func(next http.Handler) http.Handler { return next })
	f.srv = httptest.NewServer(r)
	t.Cleanup(f.srv.Close)
	return f
}

// user creates a member of f.org, also of f.other when shared.
func (f *scimFix) user(email, externalID string, shared bool) models.User {
	f.t.Helper()
	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, models.User{ID: ulid.New(), Email: email, ExternalID: externalID, DisplayName: "Old", Name: "Old"})
	if err != nil {
		f.t.Fatal(err)
	}
	orgs := []models.ULID{f.org}
	if shared {
		orgs = append(orgs, f.other)
	}
	for _, o := range orgs {
		if err := f.store.UpsertOrganizationMember(ctx, models.OrganizationMember{OrganizationID: o, UserID: u.ID, Role: models.OrgRoleMember}); err != nil {
			f.t.Fatal(err)
		}
	}
	return u
}

func (f *scimFix) do(method, path, body string) int {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+"/scim/v2"+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// unchanged asserts the stored address, profile and membership survived a refusal.
func (f *scimFix) unchanged(u models.User) {
	f.t.Helper()
	got, err := f.store.UserByID(context.Background(), u.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	if got.Email != u.Email || got.DisplayName != u.DisplayName || got.ExternalID != u.ExternalID {
		f.t.Errorf("user changed: %q %q %q", got.Email, got.DisplayName, got.ExternalID)
	}
	if _, err := f.store.OrganizationMemberRole(context.Background(), f.org, u.ID); err != nil {
		f.t.Errorf("membership: %v", err)
	}
	if len(f.disabled) != 0 {
		f.t.Errorf("disabled: %v", f.disabled)
	}
}

func patchBody(ops ...string) string {
	return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + strings.Join(ops, ",") + `]}`
}

const (
	opEmail    = `{"op":"replace","path":"userName","value":"new@x.test"}`
	opName     = `{"op":"replace","path":"displayName","value":"New"}`
	opInactive = `{"op":"replace","path":"active","value":false}`
	createBody = `{"userName":"new@x.test","externalId":"e1","displayName":"Old"}`
)

func TestSCIMUserWriteRefusals(t *testing.T) {
	cases := []struct {
		name           string
		shared, proven bool
		proofErr       error
		fail           string
		method, body   string
		want           int
	}{
		{"patch email unproven", false, false, nil, "", "PATCH", patchBody(opEmail), 403},
		{"patch email shared", true, true, nil, "", "PATCH", patchBody(opEmail), 403},
		{"patch email proof error", false, true, errBoom, "", "PATCH", patchBody(opEmail), 500},
		{"patch email org lookup error", false, true, nil, "orgs", "PATCH", patchBody(opEmail), 500},
		{"patch profile shared", true, true, nil, "", "PATCH", patchBody(opName), 403},
		{"patch profile org lookup error", false, true, nil, "orgs", "PATCH", patchBody(opName), 500},
		{"create email unproven", false, false, nil, "", "POST", createBody, 403},
		{"create email proof error", false, true, errBoom, "", "POST", createBody, 500},
		{"create profile shared", true, true, nil, "", "POST", `{"userName":"old@x.test","externalId":"e1","displayName":"New"}`, 403},
		{"delete proof error", false, true, errBoom, "", "DELETE", "", 500},
		{"delete unproven token revoke error", false, false, nil, "tokens", "DELETE", "", 500},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSCIMFix(t)
			u := f.user("old@x.test", "e1", c.shared)
			f.proven, f.proofErr, f.store.fail = c.proven, c.proofErr, c.fail
			path := "/Users/" + u.ID.String()
			if c.method == "POST" {
				path = "/Users"
			}
			if got := f.do(c.method, path, c.body); got != c.want {
				t.Errorf("status = %d, want %d", got, c.want)
			}
			f.store.fail = ""
			f.unchanged(u)
		})
	}
}

// A refused address or profile change must not stop the deactivation.
func TestSCIMDeactivationDropsRefusedChanges(t *testing.T) {
	for _, shared := range []bool{false, true} {
		f := newSCIMFix(t)
		u := f.user("old@x.test", "e1", shared)
		f.proven = false
		if got := f.do("PATCH", "/Users/"+u.ID.String(), patchBody(opEmail, opName, opInactive)); got != 200 {
			t.Fatalf("shared=%v: status = %d", shared, got)
		}
		got, err := f.store.UserByID(context.Background(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Email != u.Email || (shared && got.DisplayName != "Old") {
			t.Errorf("shared=%v: stored %q %q", shared, got.Email, got.DisplayName)
		}
		if _, err := f.store.OrganizationMemberRole(context.Background(), f.org, u.ID); err == nil {
			t.Errorf("shared=%v: membership survived", shared)
		}
		if len(f.disabled) != 0 {
			t.Errorf("shared=%v: unproven account disabled", shared)
		}
	}
}

func TestSCIMDeleteOfUnprovenUserRevokesTokensOnly(t *testing.T) {
	f := newSCIMFix(t)
	u := f.user("old@x.test", "e1", false)
	if _, err := f.store.InsertAPIToken(context.Background(), theauth.APIToken{ID: ulid.New(), OwnerID: u.ID, TokenHash: []byte("h")}); err != nil {
		t.Fatal(err)
	}
	if got := f.do("DELETE", "/Users/"+u.ID.String(), ""); got != 204 {
		t.Fatalf("status = %d", got)
	}
	tokens, err := f.store.APITokensByOwner(context.Background(), u.ID)
	if err != nil || len(tokens) != 1 || tokens[0].RevokedAt == nil {
		t.Errorf("token not revoked: %+v %v", tokens, err)
	}
	if len(f.disabled) != 0 {
		t.Error("unproven account disabled")
	}
}

// A deprovisioned account is claimed back by email only when the address is proven.
func TestSCIMClaimBack(t *testing.T) {
	for _, c := range []struct {
		proven   bool
		proofErr error
		want     int
	}{{true, nil, 200}, {false, nil, 409}, {true, errBoom, 500}} {
		f := newSCIMFix(t)
		u := f.user("old@x.test", "e1", false)
		if err := f.store.DeleteOrganizationMember(context.Background(), f.org, u.ID); err != nil {
			t.Fatal(err)
		}
		f.proven, f.proofErr = c.proven, c.proofErr
		if got := f.do("POST", "/Users", `{"userName":"old@x.test","externalId":"e1","displayName":"Old"}`); got != c.want {
			t.Errorf("proven=%v err=%v: status = %d, want %d", c.proven, c.proofErr, got, c.want)
		}
		_, err := f.store.OrganizationMemberRole(context.Background(), f.org, u.ID)
		if (err == nil) != (c.want == 200) {
			t.Errorf("proven=%v err=%v: membership err = %v", c.proven, c.proofErr, err)
		}
	}
}
