package theauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// exampleDNS stands in for the real zone: the record the domain owner would publish.
type exampleDNS map[string][]string

func (d exampleDNS) LookupTXT(_ context.Context, name string) ([]string, error) { return d[name], nil }

// exampleKeypair makes a throwaway certificate. Use your own SP keypair and the IdP's certificate.
func exampleKeypair() (certPEM, keyPEM []byte) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		log.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// SSO domains: a SAML connection claims an email domain, proves it with a DNS TXT record, and
// addresses at that domain are then routed to it.
func Example_ssoDomains() {
	ctx := context.Background()
	cert, key := exampleKeypair()
	dns, store := exampleDNS{}, memory.New()
	a, err := theauth.New(theauth.Config{
		Storage:       store,
		BaseURL:       "https://app.example.com",
		Organizations: &theauth.OrganizationsConfig{},
		SAML:          &theauth.SAMLConfig{SPCertificatePEM: cert, SPPrivateKeyPEM: key},
		SSODomains: &theauth.SSODomainsConfig{
			RequireVerified: true,
			Resolver:        dns, // omit to use the system resolver
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	owner, err := store.CreateUser(ctx, theauth.User{ID: theauth.ULID{1}, Email: "owner@acme.example"})
	if err != nil {
		log.Fatal(err)
	}
	org, err := a.CreateOrganization(ctx, "Acme", "acme", owner.ID)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := a.CreateSAMLConnection(ctx, theauth.SAMLConnectionInput{
		OrganizationID: org.ID, IdPEntityID: "https://idp.example.com", IdPSSOURL: "https://idp.example.com/sso",
		IdPX509Cert: string(cert), SPEntityID: "https://app.example.com/saml",
		SPACSURL: "https://app.example.com/auth/saml/acs", AttributeMap: theauth.DefaultSAMLAttributeMap(),
	})
	if err != nil {
		log.Fatal(err)
	}

	d, err := a.AddSSODomain(ctx, conn.ID, "Acme.example")
	if err != nil {
		log.Fatal(err)
	}
	_, found, _ := a.SSOConnectionForEmail(ctx, "jane@acme.example")
	fmt.Println(d.RecordName, found)

	dns[d.RecordName] = []string{d.RecordValue}
	if _, err := a.VerifySSODomain(ctx, d.ID); err != nil {
		log.Fatal(err)
	}
	got, found, _ := a.SSOConnectionForEmail(ctx, "jane@acme.example")
	fmt.Println(found, got.ID == conn.ID)
	// Output:
	// _theauth-challenge.acme.example false
	// true true
}
