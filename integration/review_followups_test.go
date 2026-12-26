package integration

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/pquerna/otp/totp"
)

func TestSecondFactorPathsRefuseADisabledAccount(t *testing.T) {
	ctx := context.Background()
	f := enrolledFixture(t, func(c *theauth.Config) { c.AccountState = true })
	if err := f.store.DeleteTOTPSecret(ctx, f.userID); err != nil {
		t.Fatal(err)
	}
	enr, err := testutil.BeginTOTPEnrollmentForTest(f.a, ctx, f.userID, mbEmail)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(enr.Secret, time.Now())
	recovery, err := testutil.FinishTOTPEnrollmentForTest(f.a, ctx, f.userID, enr.EnrollmentID, code)
	if err != nil {
		t.Fatal(err)
	}
	pending, _, err := testutil.IssuePending2FAForTest(f.a, ctx, f.userID, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := f.store.SetUserDisabledAt(ctx, f.userID, &now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := testutil.ConsumeRecoveryCodeForTest(f.a, ctx, pending, recovery[0]); err == nil {
		t.Error("recovery code promoted a disabled account")
	}
	next, _ := totp.GenerateCode(enr.Secret, time.Now().Add(30*time.Second))
	if _, _, err := testutil.VerifyTOTPForTest(f.a, ctx, pending, next); err == nil {
		t.Error("totp promoted a disabled account")
	}
	link, err := testutil.RequestMagicLinkForTest(f.a, ctx, mbEmail)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := testutil.ConsumeMagicLinkForTest(f.a, ctx, link); err == nil {
		t.Error("magic link gave a disabled account a pending session")
	}
}

func TestSAMLDoesNotReachAVerifiedAccountOutsideProvenDomains(t *testing.T) {
	ctx := context.Background()
	f := newSSOFixture(t, nil)
	const email = "someone@elsewhere.example"
	if status, body := f.acs(t, f.conn, email); status >= http.StatusBadRequest {
		t.Fatalf("first sign-in: %d %s", status, body)
	}
	u, err := f.store.UserByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.MarkEmailVerified(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.acs(t, f.conn, email); status != http.StatusForbidden {
		t.Errorf("linked identity: status %d, want 403", status)
	}

	now := time.Now()
	other, err := f.store.CreateUser(ctx, theauth.User{ID: newULIDForTest(), Email: "member@elsewhere.example", EmailVerifiedAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.auth.AddOrganizationMember(ctx, f.orgID, other.ID, theauth.OrgRoleMember); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.acs(t, f.conn, other.Email); status != http.StatusForbidden {
		t.Errorf("email match: status %d, want 403", status)
	}
}

func TestEmailChangeConfirmFromAnotherBrowserDropsEarlierCredentials(t *testing.T) {
	for _, held := range []bool{false, true} {
		ctx := context.Background()
		sink := &snSink{}
		f := newMBFixture(t, func(c *theauth.Config) {
			c.EmailSender = sink
			c.EmailChange = &theauth.EmailChangeConfig{}
		})
		sess, _, err := testutil.ValidateSessionForTest(f.a, ctx, f.early.Value)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.a.RequestEmailChange(ctx, *sess, ecNew); err != nil {
			t.Fatal(err)
		}
		token := ecToken(t, ecMails(snFixture{a: f.a, sink: sink}), ecNew, ecConfirm)
		var cookies []*http.Cookie
		if held {
			cookies = []*http.Cookie{f.early}
		}
		if got := f.do(http.MethodPost, ecConfirm, `{"token":"`+token+`"}`, cookies...); got != http.StatusOK {
			t.Fatalf("held=%v confirm: status %d", held, got)
		}
		hash, err := f.store.UserPasswordHashByID(ctx, f.userID)
		if err != nil || (hash != "") != held {
			t.Errorf("held=%v: password present = %v, %v", held, hash != "", err)
		}
	}
}

func TestFirstProofRevokesOAuthGrantsWithoutConnectedApps(t *testing.T) {
	ctx := context.Background()
	f := newCAFixture(t, func(c *theauth.Config) { c.ConnectedApps = nil })
	u, _ := f.user("grant@example.test")
	client := f.client("app")
	tok := f.connect(u, client)
	link, err := testutil.RequestMagicLinkForTest(f.a, ctx, u.Email)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := testutil.ConsumeMagicLinkForTest(f.a, ctx, link); err != nil {
		t.Fatal(err)
	}
	if _, err := f.refresh(client, tok.RefreshToken); err == nil {
		t.Error("refresh token from before the proof still works")
	}
}

func TestSCIMClaimBackNeedsAProvenDomain(t *testing.T) {
	fx, token := newAssertedFixture(t, fullStore)
	body := `{"userName":"back@unproven.example","externalId":"ext-1"}`
	if got := scimDo(t, fx.adminFixture, token, http.MethodPost, "/scim/v2/Users", body); got != http.StatusCreated {
		t.Fatalf("create: status %d", got)
	}
	u, err := fx.store.UserByEmail(context.Background(), "back@unproven.example")
	if err != nil {
		t.Fatal(err)
	}
	if got := scimDo(t, fx.adminFixture, token, http.MethodDelete, "/scim/v2/Users/"+u.ID.String(), ""); got != http.StatusNoContent {
		t.Fatalf("delete: status %d", got)
	}
	if got := scimDo(t, fx.adminFixture, token, http.MethodPost, "/scim/v2/Users", body); got != http.StatusConflict {
		t.Errorf("claim back: status %d, want 409", got)
	}
}

func TestSCIMDeactivateWithEmailChangeStillDeactivates(t *testing.T) {
	ctx := context.Background()
	fx, token, path, id := scimUnprovenUser(t)
	if _, err := fx.store.InsertAPIToken(ctx, theauth.APIToken{
		ID: newULIDForTest(), OwnerID: id, OwnerKind: theauth.OwnerKindUser, Name: "t", TokenHash: []byte("h"), CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` +
		`{"op":"replace","path":"userName","value":"other@unproven.example"},{"op":"replace","path":"active","value":false}]}`
	if got := scimDo(t, fx.adminFixture, token, http.MethodPatch, path, patch); got != http.StatusOK {
		t.Fatalf("patch: status %d, want 200", got)
	}
	if u, err := fx.store.UserByID(ctx, id); err != nil || u.Email != scimUnproven {
		t.Errorf("address = %v, %v", u, err)
	}
	if orgs, _ := fx.store.OrganizationsByUser(ctx, id); len(orgs) != 0 {
		t.Errorf("memberships = %d", len(orgs))
	}
	tokens, err := fx.store.APITokensByOwner(ctx, id)
	if err != nil || len(tokens) != 1 || tokens[0].RevokedAt == nil {
		t.Errorf("api token not revoked: %v, %v", tokens, err)
	}
}

func TestOAuthConflictHookSeesNoEarlierCredentials(t *testing.T) {
	f := newMBFixture(t, func(c *theauth.Config) {
		c.LifecycleHooks = &theauth.LifecycleHooks{OnOAuthConflict: func(context.Context, theauth.OAuthConflictPayload) (string, error) {
			return "/link", nil
		}}
	})
	f.oauth()
	f.want("")
}

// goneStore removes a passkey but reports it as already gone.
type goneStore struct{ *memory.Store }

func (s goneStore) DeleteWebAuthnCredential(ctx context.Context, id, userID theauth.ULID) error {
	if err := s.Store.DeleteWebAuthnCredential(ctx, id, userID); err != nil {
		return err
	}
	return theauth.ErrStorageNotFound
}

func TestFirstProofToleratesAPasskeyAlreadyGone(t *testing.T) {
	f := newMBFixture(t, func(c *theauth.Config) { c.Storage = goneStore{c.Storage.(*memory.Store)} })
	f.magicLink()
	f.want("")
}

var confirmField = regexp.MustCompile(`name="token" value="([^"]+)"`)

func TestMagicLinkGetAsksBeforeRemovingCredentials(t *testing.T) {
	f := newMBFixture(t)
	tok, err := testutil.RequestMagicLinkForTest(f.a, context.Background(), mbEmail)
	if err != nil {
		t.Fatal(err)
	}
	// A scanner follows the link twice; nothing is spent or removed.
	var page string
	for range 2 {
		resp, err := noFollow.Get(f.srv.URL + "/auth/magic-link/verify?token=" + url.QueryEscape(tok))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		page = string(body)
		if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 0 || !confirmField.MatchString(page) {
			t.Fatalf("GET: status %d cookies %d body %s", resp.StatusCode, len(resp.Cookies()), page)
		}
	}
	if got := strings.Join(f.remaining(), ","); got != mbAll {
		t.Fatalf("GET removed credentials: %q", got)
	}
	form := url.Values{"token": {confirmField.FindStringSubmatch(page)[1]}}
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/auth/magic-link/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost")
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) == 0 {
		t.Fatalf("POST: status %d", resp.StatusCode)
	}
	f.want("")
}

func TestResetWithSCIMVerifiesOnlyTheMailedAddress(t *testing.T) {
	for _, moved := range []bool{false, true} {
		ctx := context.Background()
		f := newMBFixture(t, func(c *theauth.Config) {
			c.SCIM = &theauth.SCIMConfig{}
			c.Organizations = &theauth.OrganizationsConfig{}
		})
		tok, err := testutil.RequestPasswordResetForTest(f.a, ctx, mbEmail)
		if err != nil {
			t.Fatal(err)
		}
		if moved {
			u, err := f.store.UserByID(ctx, f.userID)
			if err != nil {
				t.Fatal(err)
			}
			u.Email = "moved@example.com"
			if err := f.store.UpdateUserSCIM(ctx, *u); err != nil {
				t.Fatal(err)
			}
		}
		body := `{"token":"` + tok + `","newPassword":"second-password-456"}`
		if got := f.do(http.MethodPost, "/auth/email-password/reset", body); got != http.StatusOK {
			t.Fatalf("reset: status %d", got)
		}
		u, err := f.store.UserByID(ctx, f.userID)
		if err != nil || (u.EmailVerifiedAt != nil) == moved {
			t.Errorf("moved=%v: verified = %v, %v", moved, u.EmailVerifiedAt != nil, err)
		}
	}
}
