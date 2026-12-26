package spiffe

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func TestVerifyX509BoundsPresentedRSAKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("spiffe://example.org/device")
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		Subject: pkix.Name{CommonName: "leaf"}, KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{uri},
	}
	parse := func(tmpl *x509.Certificate) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	chain := []*x509.Certificate{parse(leaf), parse(ca)}
	bundle, err := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "use": "x509-svid", "x5c": []string{base64.StdEncoding.EncodeToString(chain[1].Raw)},
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(map[string]TrustDomainConfig{"example.org": {Bundle: bundle}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ferr := VerifyX509(context.Background(), chain, store, X509Options{}); ferr != nil {
		t.Fatalf("within the ceiling: %v", ferr)
	}
	t.Setenv("THEAUTH_RSA_MAX_BITS", "2048")
	if _, ferr := VerifyX509(context.Background(), chain, store, X509Options{}); ferr == nil {
		t.Fatal("a chain key over the ceiling was accepted")
	}
}
