package integration

import (
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/samltest"
)

// authnRequestID starts an SP-initiated sign-in and returns the id of the request it sent.
func authnRequestID(t *testing.T, a *theauth.TheAuth, conn theauth.ULID) string {
	t.Helper()
	redirect, err := a.BeginSAMLLogin(context.Background(), conn, "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := io.ReadAll(flate.NewReader(strings.NewReader(string(raw))))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		ID string `xml:"ID,attr"`
	}
	if err := xml.Unmarshal(doc, &req); err != nil || req.ID == "" {
		t.Fatalf("authn request id: %q, %v", req.ID, err)
	}
	return req.ID
}

func TestIdPInitiatedSignInIsOffUnlessTheConnectionEnablesIt(t *testing.T) {
	ctx := context.Background()
	f := newSSOFixture(t, nil)
	// A connection created without asking for it.
	conn, err := f.auth.CreateSAMLConnection(ctx, theauth.SAMLConnectionInput{
		OrganizationID: f.orgID, IdPEntityID: samltest.IdPEntityID(), IdPSSOURL: samltest.IdPSSOURL(),
		IdPX509Cert: samltest.IdPCertPEM(), SPEntityID: "https://sp.example.test/saml",
		SPACSURL: "https://sp.example.test/auth/saml/acs", AttributeMap: theauth.DefaultSAMLAttributeMap(),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.conn = conn
	signIn := func(email, inResponseTo string) error {
		t.Helper()
		as := samltest.Default(f.conn.SPEntityID, f.conn.SPACSURL)
		as.Email, as.NameID, as.InResponseTo = email, email, inResponseTo
		enc, err := as.SignAndEncode()
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = f.auth.FinishSAMLLogin(ctx, f.conn.ID, enc, "ua", "127.0.0.1")
		return err
	}
	if f.conn.AllowIDPInitiated {
		t.Fatal("a new connection allows IdP-initiated sign-in")
	}
	if err := signIn("unsolicited@samltest.local", ""); !errors.Is(err, theauth.ErrSAMLInvalidAssertion) {
		t.Errorf("unsolicited, disabled: %v, want ErrSAMLInvalidAssertion", err)
	}
	if _, err := f.store.UserByEmail(ctx, "unsolicited@samltest.local"); err == nil {
		t.Error("a refused sign-in created the account")
	}
	if err := signIn("asked@samltest.local", authnRequestID(t, f.auth, f.conn.ID)); err != nil {
		t.Errorf("SP-initiated, disabled: %v", err)
	}

	base := "/auth/orgs/" + f.orgID.String() + "/saml/connections/" + f.conn.ID.String()
	if err := f.auth.AddOrganizationMember(ctx, f.orgID, f.ownerUser.ID, theauth.OrgRoleOwner); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"idpEntityId": f.conn.IdPEntityID, "idpSsoUrl": f.conn.IdPSSOURL, "idpX509Cert": f.conn.IdPX509Cert,
		"spEntityId": f.conn.SPEntityID, "spAcsUrl": f.conn.SPACSURL, "allowIdpInitiated": true,
	}
	if resp, raw := f.do(t, http.MethodPut, base, f.ownerTok, body); resp.StatusCode != http.StatusOK {
		t.Fatalf("enable: status %d: %s", resp.StatusCode, raw)
	}
	got, err := f.auth.SAMLConnectionByID(ctx, f.conn.ID)
	if err != nil || !got.AllowIDPInitiated {
		t.Fatalf("after enable: %+v, %v", got, err)
	}
	if err := signIn("welcome@samltest.local", ""); err != nil {
		t.Errorf("unsolicited, enabled: %v", err)
	}
}
