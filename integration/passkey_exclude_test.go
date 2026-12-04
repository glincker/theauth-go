package integration

import (
	"context"
	"net/http"
	"slices"
	"testing"
)

// Without exclusions a user can register the same authenticator twice.
func TestPasskeyRegistrationExcludesExistingCredentials(t *testing.T) {
	f := newPKFixture(t, nil)
	other := f.mkUser(t, "pk-exclude@example.test")
	f.passkey(t, other)
	sess := f.signin(t, f.user.Email).cookies["theauth_session"]

	ids := func(opts pkOptions) []string {
		out := []string{}
		for _, c := range opts.PublicKey.ExcludeCredentials {
			out = append(out, c.ID)
		}
		slices.Sort(out)
		return out
	}
	begin := func() pkOptions {
		r := f.do(t, http.MethodPost, registerBegin, "", nil, sess)
		if r.status != http.StatusOK {
			t.Fatalf("begin = %d %s", r.status, r.body)
		}
		return pkDecode[pkOptions](t, r)
	}
	if got := ids(begin()); len(got) != 0 {
		t.Fatalf("a user without passkeys excludes %v", got)
	}
	_, first := f.passkey(t, f.user)
	_, second := f.passkey(t, f.user)
	want := []string{softB64(first.CredentialID), softB64(second.CredentialID)}
	slices.Sort(want)
	opts := begin()
	if got := ids(opts); !slices.Equal(got, want) {
		t.Fatalf("excludeCredentials = %v, want %v", got, want)
	}
	if opts.Mediation != "" || opts.PublicKey.AuthenticatorSelection.ResidentKey == "required" {
		t.Fatalf("a normal ceremony changed more than the exclusions: %+v", opts)
	}
	creation, _, err := f.a.BeginPasskeyRegistration(context.Background(), f.user.ID)
	if err != nil || len(creation.Response.CredentialExcludeList) != 2 {
		t.Fatalf("Go API exclusions: %v", err)
	}
}
