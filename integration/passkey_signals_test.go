package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func newPKFixture(t *testing.T, mutate func(*theauth.WebAuthnConfig)) snFixture {
	t.Helper()
	return newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.WebAuthn = &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "pk", RPOrigins: []string{"http://localhost"}}
		if mutate != nil {
			mutate(c.WebAuthn)
		}
	})
}

// passkey registers a normal passkey for u through the Go API.
func (f snFixture) passkey(t *testing.T, u theauth.User) (*softAuthenticator, theauth.WebAuthnCredential) {
	t.Helper()
	sa := newSoftAuthenticator(t, "localhost", "http://localhost")
	creation, tok, err := f.a.BeginPasskeyRegistration(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := f.a.FinishPasskeyRegistration(context.Background(), u.ID, tok, "key",
		strings.NewReader(string(sa.register(t, softB64([]byte(creation.Response.Challenge))))))
	if err != nil {
		t.Fatal(err)
	}
	return sa, cred
}

type pkOptions struct {
	Mediation string `json:"mediation"`
	PublicKey struct {
		Challenge          string `json:"challenge"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
		AuthenticatorSelection struct {
			ResidentKey string `json:"residentKey"`
		} `json:"authenticatorSelection"`
	} `json:"publicKey"`
}

func pkDecode[T any](t *testing.T, r snResp) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(r.body), &v); err != nil {
		t.Fatalf("decode %d %q: %v", r.status, r.body, err)
	}
	return v
}

func (f snFixture) passkeyLogin(t *testing.T, sa *softAuthenticator, handle []byte, tamper func([]byte) []byte) snResp {
	t.Helper()
	begin := f.do(t, http.MethodPost, "/auth/webauthn/login/begin", "", nil)
	body := sa.assert(t, pkDecode[pkOptions](t, begin).PublicKey.Challenge, handle)
	if tamper != nil {
		body = tamper(body)
	}
	return f.do(t, http.MethodPost, "/auth/webauthn/login/finish", string(body), nil, begin.cookies["theauth_webauthn_chal"])
}

func signalUnknown(c *theauth.WebAuthnConfig) { c.SignalUnknownCredentials = true }

// A browser may delete a passkey it is told is unknown, and another deployment on the same RP ID
// may rely on it, so the answer is opt in.
func TestPasskeyUnknownCredentialOffByDefault(t *testing.T) {
	f := newPKFixture(t, nil)
	stranger := newSoftAuthenticator(t, "localhost", "http://localhost")
	r := f.passkeyLogin(t, stranger, f.user.ID[:], nil)
	got := pkDecode[map[string]any](t, r)
	if r.status != http.StatusUnauthorized || len(got) != 2 || got["code"] != "webauthn_error" || got["message"] != "validate assertion failed" {
		t.Fatalf("%d %s", r.status, r.body)
	}
	_, tok, err := f.a.BeginPasskeyLogin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.a.FinishPasskeyLogin(context.Background(), tok, strings.NewReader(string(stranger.assert(t, "x", f.user.ID[:]))), "", "")
	if err == nil || errors.Is(err, theauth.ErrPasskeyUnknown) {
		t.Fatalf("Go API = %v", err)
	}
}

func TestPasskeyUnknownSignalSharedRPIDFinding(t *testing.T) {
	for _, c := range []struct {
		base, rpID string
		on, want   bool
	}{
		{"https://app1.example.com", "example.com", true, true},
		{"https://example.com", "example.com", true, false},
		{"https://app1.example.com", "example.com", false, false},
	} {
		a, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: c.base, WebAuthn: &theauth.WebAuthnConfig{
			RPID: c.rpID, RPDisplayName: "pk", RPOrigins: []string{c.base}, SignalUnknownCredentials: c.on,
		}})
		if err != nil {
			t.Fatal(err)
		}
		if got := hasFinding(a, theauth.DoctorWebAuthnUnknownSignalShared); got != c.want {
			t.Errorf("%+v: finding %v", c, got)
		}
		a.Close()
	}
}

func TestPasskeyUnknownCredentialResponse(t *testing.T) {
	f := newPKFixture(t, signalUnknown)
	stranger := newSoftAuthenticator(t, "localhost", "http://localhost")
	deleted, cred := f.passkey(t, f.user)
	if err := f.store.DeleteWebAuthnCredential(context.Background(), cred.ID, f.user.ID); err != nil {
		t.Fatal(err)
	}
	ghost := newULIDForTest()
	for name, c := range map[string]struct {
		sa     *softAuthenticator
		handle []byte
	}{
		"never existed, real user": {stranger, f.user.ID[:]},
		"never existed, no user":   {stranger, ghost[:]},
		"deleted":                  {deleted, f.user.ID[:]},
	} {
		r := f.passkeyLogin(t, c.sa, c.handle, nil)
		got := pkDecode[map[string]any](t, r)
		want := map[string]any{"code": "passkey_unknown", "message": "validate assertion failed", "rpId": "localhost", "credentialId": softB64(c.sa.credID)}
		if r.status != http.StatusUnauthorized || len(got) != len(want) {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("%s: %s = %v, want %v", name, k, got[k], v)
			}
		}
		if r.cookies["theauth_session"] != nil {
			t.Fatalf("%s: session issued", name)
		}
	}

	// A known credential that fails verification must never be signalled for removal.
	known, _ := f.passkey(t, f.user)
	other := newSoftAuthenticator(t, "localhost", "http://localhost")
	other.credID = known.credID
	for name, r := range map[string]snResp{
		"bad signature": f.passkeyLogin(t, other, f.user.ID[:], nil),
		"wrong user":    f.passkeyLogin(t, known, ghost[:], nil),
	} {
		if r.status != http.StatusUnauthorized || strings.Contains(r.body, "passkey_unknown") || strings.Contains(r.body, "credentialId") {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
}

type pkFailStore struct{ *memory.Store }

func (s pkFailStore) WebAuthnCredentialByCredentialID(context.Context, []byte) (*theauth.WebAuthnCredential, error) {
	return nil, errors.New("db down")
}

func TestPasskeyUnknownNotReportedOnStorageFailure(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.SigninNotices = nil
		c.Storage = pkFailStore{memory.New()}
		c.WebAuthn = &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "pk", RPOrigins: []string{"http://localhost"}}
		signalUnknown(c.WebAuthn)
	})
	sa := newSoftAuthenticator(t, "localhost", "http://localhost")
	r := f.passkeyLogin(t, sa, f.user.ID[:], nil)
	if r.status == http.StatusOK || strings.Contains(r.body, "passkey_unknown") {
		t.Fatalf("storage failure answered %d %s", r.status, r.body)
	}
	_, tok, err := f.a.BeginPasskeyLogin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.a.FinishPasskeyLogin(context.Background(), tok, strings.NewReader(string(sa.assert(t, "x", f.user.ID[:]))), "", "")
	if errors.Is(err, theauth.ErrPasskeyUnknown) {
		t.Fatalf("storage failure = %v", err)
	}
}

func TestPasskeySignalsEndpoint(t *testing.T) {
	f := newPKFixture(t, nil)
	ctx := context.Background()
	other := f.mkUser(t, "pk-other@example.test")
	_, mine := f.passkey(t, f.user)
	_, theirs := f.passkey(t, other)
	if r := f.do(t, http.MethodGet, "/auth/webauthn/signals", "", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d %s", r.status, r.body)
	}
	cookie := f.signin(t, f.user.Email).cookies["theauth_session"]
	r := f.do(t, http.MethodGet, "/auth/webauthn/signals?userId="+other.ID.String(), "", nil, cookie)
	got := pkDecode[map[string]any](t, r)
	if r.status != http.StatusOK || len(got) != 5 || got["rpId"] != "localhost" || got["userId"] != softB64(f.user.ID[:]) ||
		got["name"] != f.user.Email || got["displayName"] != f.user.Email || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("signals = %d %s", r.status, r.body)
	}
	if ids, _ := got["allAcceptedCredentialIds"].([]any); len(ids) != 1 || ids[0] != softB64(mine.CredentialID) {
		t.Fatalf("ids = %v", got["allAcceptedCredentialIds"])
	}
	sig, err := f.a.PasskeySignals(ctx, other.ID)
	if err != nil || !slices.Equal(sig.AllAcceptedCredentialIDs, []string{softB64(theirs.CredentialID)}) {
		t.Fatalf("PasskeySignals = %+v, %v", sig, err)
	}

	// Default responses of delete and rename are unchanged.
	path := "/auth/webauthn/credentials/" + mine.ID.String()
	if r := f.do(t, http.MethodPatch, path, `{"name":"new"}`, nil, cookie); r.status != http.StatusNoContent || r.body != "" {
		t.Fatalf("rename = %d %q", r.status, r.body)
	}
	if r := f.do(t, http.MethodDelete, path, "", nil, cookie); r.status != http.StatusNoContent || r.body != "" {
		t.Fatalf("delete = %d %q", r.status, r.body)
	}
	// An empty list must be a JSON array, which the browser method requires.
	if r := f.do(t, http.MethodGet, "/auth/webauthn/signals", "", nil, cookie); !strings.Contains(r.body, `"allAcceptedCredentialIds":[]`) {
		t.Fatalf("empty signals = %s", r.body)
	}
}

func TestPasskeySignalsInResponses(t *testing.T) {
	f := newPKFixture(t, func(c *theauth.WebAuthnConfig) { c.SignalsInResponses = true })
	other := f.mkUser(t, "pk-other@example.test")
	_, keep := f.passkey(t, f.user)
	_, drop := f.passkey(t, f.user)
	_, theirs := f.passkey(t, other)
	cookie := f.signin(t, f.user.Email).cookies["theauth_session"]
	type resp struct {
		Signals theauth.PasskeySignals `json:"signals"`
	}
	r := f.do(t, http.MethodPatch, "/auth/webauthn/credentials/"+keep.ID.String(), `{"name":"new"}`, nil, cookie)
	if got := pkDecode[resp](t, r).Signals; r.status != http.StatusOK || len(got.AllAcceptedCredentialIDs) != 2 {
		t.Fatalf("rename = %d %s", r.status, r.body)
	}
	r = f.do(t, http.MethodDelete, "/auth/webauthn/credentials/"+drop.ID.String(), "", nil, cookie)
	got := pkDecode[resp](t, r).Signals
	if r.status != http.StatusOK || got.UserID != softB64(f.user.ID[:]) || !slices.Equal(got.AllAcceptedCredentialIDs, []string{softB64(keep.CredentialID)}) {
		t.Fatalf("delete = %d %s", r.status, r.body)
	}
	r = f.do(t, http.MethodDelete, "/auth/webauthn/credentials/"+theirs.ID.String(), "", nil, cookie)
	if r.status == http.StatusOK || strings.Contains(r.body, "signals") {
		t.Fatalf("cross user delete = %d %s", r.status, r.body)
	}
	if left, err := f.a.PasskeySignals(context.Background(), other.ID); err != nil || len(left.AllAcceptedCredentialIDs) != 1 {
		t.Fatalf("other user's passkeys = %+v, %v", left, err)
	}
}
