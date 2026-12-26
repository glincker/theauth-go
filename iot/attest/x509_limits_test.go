package attest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func rsaSelfSigned(t *testing.T, bits int, name string) *certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := parseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestVerifyCertSignatureBoundsRSAKeys(t *testing.T) {
	cert := rsaSelfSigned(t, 3072, "a")
	if !verifyCertSignature(cert, cert.spki) {
		t.Fatal("3072 bit key refused under the default ceiling")
	}
	t.Setenv("THEAUTH_RSA_MAX_BITS", "2048")
	if verifyCertSignature(cert, cert.spki) {
		t.Fatal("key above the ceiling was used")
	}
}

func TestVerifyChainChecksAnchorBeforeSignatures(t *testing.T) {
	leaf, anchor := rsaSelfSigned(t, 2048, "leaf"), rsaSelfSigned(t, 2048, "root")
	got, err := verifyChain([]*certificate{leaf, rsaSelfSigned(t, 2048, "leaf")}, []*certificate{anchor}, chainOptions{now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if got.ok || !strings.Contains(got.reason, "trusted root") {
		t.Fatalf("result = %+v, want the untrusted root reason", got)
	}
}
