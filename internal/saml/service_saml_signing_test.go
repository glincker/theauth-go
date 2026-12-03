package saml_test

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/url"
	"strings"
	"testing"
)

// SAML bindings 3.4.4.1: the redirect binding signature covers the encoded query up to SigAlg.
func TestAuthnRequestRedirectIsSigned(t *testing.T) {
	a, store, certPEM, _ := newSAMLTestAuth(t)
	_, conn := seedSAMLConnection(t, a, store)
	redirect, err := a.BeginSAMLLogin(context.Background(), conn.ID, "/after")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	signed, encodedSig, found := strings.Cut(u.RawQuery, "&Signature=")
	if !found || !strings.Contains(signed, "SigAlg=") {
		t.Fatalf("AuthnRequest is unsigned: %s", u.RawQuery)
	}
	rawSig, err := url.QueryUnescape(encodedSig)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(rawSig)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("SP certificate is not RSA")
	}
	// Parameters before the SAML ones (an IdP URL with its own query) are not covered.
	signed = signed[strings.Index(signed, "SAMLRequest="):]
	sum := sha256.Sum256([]byte(signed))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("signature does not verify over %q: %v", signed, err)
	}
	md, err := a.SAMLMetadataXML(context.Background(), conn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), `AuthnRequestsSigned="true"`) {
		t.Errorf("metadata does not announce signed requests: %s", md)
	}
}
