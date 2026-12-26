package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
)

func TestPasskeyRSAKeysAreBounded(t *testing.T) {
	f := newPKFixture(t, nil)
	ctx := context.Background()
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	sa := newSoftAuthenticator(t, "localhost", "http://localhost")
	sa.rsaPriv = priv
	register := func() error {
		creation, tok, err := f.a.BeginPasskeyRegistration(ctx, f.user.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.a.FinishPasskeyRegistration(ctx, f.user.ID, tok, "key",
			strings.NewReader(string(sa.register(t, softB64([]byte(creation.Response.Challenge))))))
		return err
	}
	login := func() error {
		assertion, tok, err := f.a.BeginPasskeyLogin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		body := sa.assert(t, softB64([]byte(assertion.Response.Challenge)), f.user.ID[:])
		_, _, err = f.a.FinishPasskeyLogin(ctx, tok, strings.NewReader(string(body)), "", "")
		return err
	}
	t.Setenv("THEAUTH_RSA_MAX_BITS", "2048")
	if register() == nil {
		t.Fatal("a key over the ceiling was registered")
	}
	t.Setenv("THEAUTH_RSA_MAX_BITS", "4096")
	if err := register(); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := login(); err != nil {
		t.Fatalf("login: %v", err)
	}
	t.Setenv("THEAUTH_RSA_MAX_BITS", "2048")
	if login() == nil {
		t.Fatal("a stored key over the ceiling was used")
	}
}
