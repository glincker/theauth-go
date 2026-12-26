package saml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestSavedIdPCertRSAKeyIsBounded(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	in := SAMLConnectionInput{
		OrganizationID: [16]byte{1}, IdPEntityID: "idp", IdPSSOURL: "https://idp.example.com/sso",
		IdPX509Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		SPEntityID:  "sp", SPACSURL: "https://sp.example.com/acs",
	}
	if err := validateInput(&in); err != nil {
		t.Fatalf("within the ceiling: %v", err)
	}
	t.Setenv("THEAUTH_RSA_MAX_BITS", "2048")
	if validateInput(&in) == nil {
		t.Fatal("a certificate key over the ceiling was saved")
	}
}
