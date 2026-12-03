package storagetest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// ConnectedAppsSuiteStorage is the storage RunConnectedApps needs.
type ConnectedAppsSuiteStorage interface {
	theauth.UserStorage
	theauth.OAuthServerStorage
	theauth.ConnectedAppStorage
}

// RunConnectedApps runs the connected apps contract: listing live grants, revocation watermarks
// and revocation by user and client. Client ids match byte for byte. Times are whole seconds.
func RunConnectedApps(t *testing.T, store ConnectedAppsSuiteStorage) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	owner := mkUser(t, store, "ca-owner@storagetest.example")
	other := mkUser(t, store, "ca-other@storagetest.example")
	appA, appB := "ca-app-a-"+newID().String(), "ca-app-b-"+newID().String()
	ensureOAuthClient(t, store, appA)
	ensureOAuthClient(t, store, appB)

	refresh := func(t *testing.T, user theauth.ULID, client string, family theauth.ULID, issued, expires time.Time) theauth.RefreshToken {
		t.Helper()
		id := newID()
		uid := user
		rt := theauth.RefreshToken{
			ID: id, Hash: sha256Hash([]byte("ca-" + id.String())), FamilyID: family, ClientID: client, UserID: &uid,
			Scope: []string{"files.read"}, Resource: "https://files.example.com/mcp", ParentJTI: "jti-" + id.String(),
			IssuedAt: issued, ExpiresAt: expires,
		}
		if err := store.InsertRefreshToken(ctx, rt); err != nil {
			t.Fatalf("InsertRefreshToken: %v", err)
		}
		return rt
	}
	revoked := func(t *testing.T, rt theauth.RefreshToken) bool {
		t.Helper()
		got, err := store.RefreshTokenByHash(ctx, rt.Hash)
		if err != nil {
			t.Fatalf("RefreshTokenByHash: %v", err)
		}
		return got.RevokedAt != nil
	}

	famA, famDead, famOld := newID(), newID(), newID()
	rotated := refresh(t, owner, appA, famA, now.Add(-2*time.Hour), now.Add(24*time.Hour))
	if err := store.RevokeRefreshToken(ctx, rotated.Hash, "rotated"); err != nil {
		t.Fatalf("RevokeRefreshToken: %v", err)
	}
	live := refresh(t, owner, appA, famA, now.Add(-time.Hour), now.Add(48*time.Hour))
	dead := refresh(t, owner, appB, famDead, now.Add(-time.Hour), now.Add(24*time.Hour))
	if err := store.RevokeRefreshToken(ctx, dead.Hash, "explicit revoke"); err != nil {
		t.Fatalf("RevokeRefreshToken: %v", err)
	}
	expired := refresh(t, owner, appB, famOld, now.Add(-48*time.Hour), now.Add(-time.Hour))
	foreign := refresh(t, other, appA, newID(), now.Add(-time.Hour), now.Add(24*time.Hour))

	t.Run("ListLiveGrants", func(t *testing.T) {
		rows, err := store.ListUserOAuthGrants(ctx, owner, now)
		if err != nil {
			t.Fatalf("ListUserOAuthGrants: %v", err)
		}
		if len(rows) != 1 {
			t.Fatalf("rows = %d, want only the live family: %+v", len(rows), rows)
		}
		r := rows[0]
		if r.ClientID != appA || r.FamilyID != famA || r.Resource != live.Resource || len(r.Scope) != 1 || r.Scope[0] != "files.read" {
			t.Fatalf("row = %+v", r)
		}
		if !r.FirstIssuedAt.Equal(rotated.IssuedAt) || !r.IssuedAt.Equal(live.IssuedAt) || !r.ExpiresAt.Equal(live.ExpiresAt) {
			t.Fatalf("times = first %s issued %s expires %s", r.FirstIssuedAt, r.IssuedAt, r.ExpiresAt)
		}
		none, err := store.ListUserOAuthGrants(ctx, newID(), now)
		if err != nil || len(none) != 0 {
			t.Fatalf("unknown user = %v, %v", none, err)
		}
	})

	t.Run("Watermark", func(t *testing.T) {
		urlClient := "https://Client.example.com/" + strings.Repeat("m", 600) + "/" + newID().String()
		for _, c := range []string{appA, urlClient} {
			if _, err := store.OAuthGrantRevocationByUserClient(ctx, owner, c); !errors.Is(err, theauth.ErrStorageNotFound) {
				t.Fatalf("missing watermark = %v, want ErrStorageNotFound", err)
			}
		}
		mark := theauth.OAuthGrantRevocation{UserID: owner, ClientID: urlClient, RevokedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := store.PutOAuthGrantRevocation(ctx, mark); err != nil {
			t.Fatalf("PutOAuthGrantRevocation: %v", err)
		}
		get := func() theauth.OAuthGrantRevocation {
			got, err := store.OAuthGrantRevocationByUserClient(ctx, owner, urlClient)
			if err != nil {
				t.Fatalf("OAuthGrantRevocationByUserClient: %v", err)
			}
			return *got
		}
		if got := get(); got.UserID != owner || got.ClientID != urlClient || !got.RevokedAt.Equal(now) || !got.ExpiresAt.Equal(mark.ExpiresAt) {
			t.Fatalf("watermark = %+v", got)
		}
		older := mark
		older.RevokedAt, older.ExpiresAt = now.Add(-time.Hour), now.Add(time.Minute)
		if err := store.PutOAuthGrantRevocation(ctx, older); err != nil {
			t.Fatalf("put older: %v", err)
		}
		if got := get(); !got.RevokedAt.Equal(now) || !got.ExpiresAt.Equal(mark.ExpiresAt) {
			t.Fatalf("watermark moved back: %+v", got)
		}
		newer := mark
		newer.RevokedAt, newer.ExpiresAt = now.Add(time.Minute), now.Add(2*time.Hour)
		if err := store.PutOAuthGrantRevocation(ctx, newer); err != nil {
			t.Fatalf("put newer: %v", err)
		}
		if got := get(); !got.RevokedAt.Equal(newer.RevokedAt) || !got.ExpiresAt.Equal(newer.ExpiresAt) {
			t.Fatalf("watermark not advanced: %+v", got)
		}
		for name, probe := range map[string]struct {
			user   theauth.ULID
			client string
		}{
			"other user":     {other, urlClient},
			"case variant":   {owner, strings.ToLower(urlClient)},
			"trailing space": {owner, urlClient + " "},
		} {
			if _, err := store.OAuthGrantRevocationByUserClient(ctx, probe.user, probe.client); !errors.Is(err, theauth.ErrStorageNotFound) {
				t.Fatalf("%s matched the watermark: %v", name, err)
			}
		}
	})

	t.Run("TokenRefs", func(t *testing.T) {
		refs, err := store.UserClientTokenRefs(ctx, owner, appA, now, now.Add(-time.Minute))
		if err != nil {
			t.Fatalf("UserClientTokenRefs: %v", err)
		}
		got := map[string]time.Time{}
		for _, r := range refs {
			got[r.JTI] = r.IssuedAt
		}
		if len(got) != 2 || !got[rotated.ParentJTI].Equal(rotated.IssuedAt) || !got[live.ParentJTI].Equal(live.IssuedAt) {
			t.Fatalf("refs = %+v, want the rotated and live rows", refs)
		}
		old, err := store.UserClientTokenRefs(ctx, owner, appB, now, now.Add(-72*time.Hour))
		if err != nil || len(old) != 2 {
			t.Fatalf("issuedAfter should keep recent expired rows: %v, %v", old, err)
		}
		old, err = store.UserClientTokenRefs(ctx, owner, appB, now, now)
		if err != nil || len(old) != 1 || old[0].JTI != dead.ParentJTI {
			t.Fatalf("unexpired rows only: %v, %v", old, err)
		}
		if v, err := store.UserClientTokenRefs(ctx, owner, strings.ToUpper(appA), now, now); err != nil || len(v) != 0 {
			t.Fatalf("case variant refs = %v, %v", v, err)
		}
	})

	t.Run("RevokeRefreshTokens", func(t *testing.T) {
		if n, err := store.RevokeUserClientRefreshTokens(ctx, owner, strings.ToUpper(appA), "x", now); err != nil || n != 0 {
			t.Fatalf("case variant revoked %d, %v", n, err)
		}
		n, err := store.RevokeUserClientRefreshTokens(ctx, owner, appA, "connected app revoked", now)
		if err != nil || n != 1 {
			t.Fatalf("revoked %d, %v; want 1", n, err)
		}
		if !revoked(t, live) || revoked(t, foreign) || revoked(t, expired) {
			t.Fatal("revoke did not stay on the user and client")
		}
		if n, err = store.RevokeUserClientRefreshTokens(ctx, owner, appA, "again", now); err != nil || n != 0 {
			t.Fatalf("second revoke = %d, %v", n, err)
		}
		if rows, err := store.ListUserOAuthGrants(ctx, owner, now); err != nil || len(rows) != 0 {
			t.Fatalf("still listed: %v, %v", rows, err)
		}
		if rows, err := store.ListUserOAuthGrants(ctx, other, now); err != nil || len(rows) != 1 {
			t.Fatalf("other user lost a grant: %v, %v", rows, err)
		}
	})

	t.Run("DeleteCodes", func(t *testing.T) {
		code := func(user theauth.ULID, client string) string {
			c := "ca-code-" + newID().String()
			if err := store.InsertAuthorizationCode(ctx, theauth.AuthorizationCode{
				Code: c, ClientID: client, UserID: user, RedirectURI: "https://example.com/callback",
				Scope: []string{"files.read"}, Resource: "https://files.example.com/mcp", CodeChallenge: "x",
				CodeChallengeMethod: "S256", ExpiresAt: now.Add(time.Minute), CreatedAt: now,
			}); err != nil {
				t.Fatalf("InsertAuthorizationCode: %v", err)
			}
			return c
		}
		mine, sameUser, sameClient := code(owner, appA), code(owner, appB), code(other, appA)
		if n, err := store.DeleteUserClientAuthorizationCodes(ctx, owner, strings.ToUpper(appA)); err != nil || n != 0 {
			t.Fatalf("case variant deleted %d, %v", n, err)
		}
		if n, err := store.DeleteUserClientAuthorizationCodes(ctx, owner, appA); err != nil || n != 1 {
			t.Fatalf("deleted %d, %v; want 1", n, err)
		}
		if _, err := store.ConsumeAuthorizationCode(ctx, mine); err == nil {
			t.Fatal("deleted code still consumable")
		}
		for _, c := range []string{sameUser, sameClient} {
			if _, err := store.ConsumeAuthorizationCode(ctx, c); err != nil {
				t.Fatalf("unrelated code removed: %v", err)
			}
		}
	})

	t.Run("RevokeOpaque", func(t *testing.T) {
		os, ok := any(store).(theauth.OpaqueTokenStorage)
		if !ok {
			t.Skip("storage does not implement OpaqueTokenStorage")
		}
		mk := func(client, jti string) []byte {
			h := sha256Hash([]byte("ca-opaque-" + newID().String()))
			if err := os.InsertOpaqueAccessToken(ctx, theauth.OpaqueAccessToken{
				Hash: h, JTI: jti, ClientID: client, Claims: []byte(`{}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("InsertOpaqueAccessToken: %v", err)
			}
			return h
		}
		j1, j2 := "ca-j1-"+newID().String(), "ca-j2-"+newID().String()
		hit, keep, foreignClient := mk(appA, j1), mk(appA, j2), mk(appB, j1)
		if n, err := store.RevokeOpaqueAccessTokensByJTI(ctx, appA, nil, now); err != nil || n != 0 {
			t.Fatalf("empty list = %d, %v", n, err)
		}
		if n, err := store.RevokeOpaqueAccessTokensByJTI(ctx, appA, []string{j1, "ca-missing"}, now); err != nil || n != 1 {
			t.Fatalf("revoked %d, %v; want 1", n, err)
		}
		for h, want := range map[string]bool{string(hit): true, string(keep): false, string(foreignClient): false} {
			got, err := os.OpaqueAccessTokenByHash(ctx, []byte(h))
			if err != nil || (got.RevokedAt != nil) != want {
				t.Fatalf("opaque revoked = %v, %v; want %v", got, err, want)
			}
		}
	})

	t.Run("CompletionNeverMovesBack", func(t *testing.T) {
		client := "ca-done-" + newID().String()
		put := func(revoked, completed time.Time) theauth.OAuthGrantRevocation {
			if err := store.PutOAuthGrantRevocation(ctx, theauth.OAuthGrantRevocation{
				UserID: owner, ClientID: client, RevokedAt: revoked, CompletedAt: completed, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("PutOAuthGrantRevocation: %v", err)
			}
			got, err := store.OAuthGrantRevocationByUserClient(ctx, owner, client)
			if err != nil {
				t.Fatalf("OAuthGrantRevocationByUserClient: %v", err)
			}
			return *got
		}
		if got := put(now, time.Time{}); !got.CompletedAt.IsZero() {
			t.Fatalf("new watermark completed: %+v", got)
		}
		if got := put(now, now); !got.CompletedAt.Equal(now) {
			t.Fatalf("completion lost: %+v", got)
		}
		later := now.Add(time.Minute)
		if got := put(later, time.Time{}); !got.CompletedAt.Equal(now) || !got.RevokedAt.Equal(later) {
			t.Fatalf("completion moved back: %+v", got)
		}
		if got := put(later, later); !got.CompletedAt.Equal(later) {
			t.Fatalf("completion not advanced: %+v", got)
		}
	})

	t.Run("UserWideWatermark", func(t *testing.T) {
		user := mkUser(t, store, "ca-wide-"+newID().String()+"@storagetest.example")
		if err := store.PutOAuthGrantRevocation(ctx, theauth.OAuthGrantRevocation{UserID: user, RevokedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatalf("PutOAuthGrantRevocation with an empty client id: %v", err)
		}
		if got, err := store.OAuthGrantRevocationByUserClient(ctx, user, ""); err != nil || !got.RevokedAt.Equal(now) {
			t.Fatalf("user wide watermark = %+v, %v", got, err)
		}
		if _, err := store.OAuthGrantRevocationByUserClient(ctx, user, appA); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("a client matched the user wide watermark: %v", err)
		}
	})

	t.Run("Evidence", func(t *testing.T) { testGrantEvidence(t, store, now) })
}

func testGrantEvidence(t *testing.T, store ConnectedAppsSuiteStorage, now time.Time) {
	ctx := context.Background()
	user := mkUser(t, store, "ca-ev-"+newID().String()+"@storagetest.example")
	bystander := mkUser(t, store, "ca-ev2-"+newID().String()+"@storagetest.example")
	client := func() string {
		id := "ca-ev-" + newID().String()
		ensureOAuthClient(t, store, id)
		return id
	}
	code := func(c string, u theauth.ULID, expires time.Time) {
		if err := store.InsertAuthorizationCode(ctx, theauth.AuthorizationCode{
			Code: "ca-ev-code-" + newID().String(), ClientID: c, UserID: u, RedirectURI: "https://example.com/callback",
			Scope: []string{"files.read"}, Resource: "https://files.example.com/mcp", CodeChallenge: "x",
			CodeChallengeMethod: "S256", ExpiresAt: expires, CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertAuthorizationCode: %v", err)
		}
	}
	refresh := func(c string, issued, expires time.Time, revoke bool) {
		id := newID()
		rt := theauth.RefreshToken{
			ID: id, Hash: sha256Hash([]byte("ca-ev-" + id.String())), FamilyID: newID(), ClientID: c, UserID: &user,
			Scope: []string{"files.read"}, Resource: "https://files.example.com/mcp", ParentJTI: id.String(),
			IssuedAt: issued, ExpiresAt: expires,
		}
		if err := store.InsertRefreshToken(ctx, rt); err != nil {
			t.Fatalf("InsertRefreshToken: %v", err)
		}
		if revoke {
			if err := store.RevokeRefreshToken(ctx, rt.Hash, "explicit revoke"); err != nil {
				t.Fatalf("RevokeRefreshToken: %v", err)
			}
		}
	}
	pendingCode, expiredCode, live, recent, old, foreign := client(), client(), client(), client(), client(), client()
	code(pendingCode, user, now.Add(time.Minute))
	code(expiredCode, user, now.Add(-time.Minute))
	code(foreign, bystander, now.Add(time.Minute))
	refresh(live, now.Add(-2*time.Hour), now.Add(time.Hour), false)
	refresh(recent, now.Add(-time.Minute), now.Add(time.Hour), true)
	refresh(old, now.Add(-2*time.Hour), now.Add(time.Hour), true)

	type seen struct {
		pending bool
		issued  time.Time
	}
	want := map[string]seen{pendingCode: {pending: true}, live: {pending: true}, recent: {issued: now.Add(-time.Minute)}}

	if devices, ok := any(store).(theauth.DeviceAuthorizationStorage); ok {
		device := func(status string) string {
			c, id := client(), newID()
			if err := devices.InsertDeviceAuthorization(ctx, theauth.DeviceAuthorization{
				ID: id, DeviceCodeHash: sha256Hash([]byte("d" + id.String())), UserCodeHash: sha256Hash([]byte("u" + id.String())),
				ClientID: c, Scope: []string{"files.read"}, Status: theauth.DeviceAuthPending, CreatedAt: now.Add(-time.Minute),
				ExpiresAt: now.Add(time.Hour), IntervalSeconds: 5,
			}); err != nil {
				t.Fatalf("InsertDeviceAuthorization: %v", err)
			}
			if won, err := devices.DecideDeviceAuthorization(ctx, id, status, user, now); err != nil || !won {
				t.Fatalf("DecideDeviceAuthorization: %v %v", won, err)
			}
			return c
		}
		want[device(theauth.DeviceAuthApproved)] = seen{issued: now}
		device(theauth.DeviceAuthDenied)
	}
	if ciba, ok := any(store).(theauth.CIBAStorage); ok {
		request := func(status string) string {
			c := client()
			if err := ciba.InsertBackchannelRequest(ctx, theauth.BackchannelRequest{
				AuthReqID: "ca-ev-" + newID().String(), ClientID: c, UserID: &user, Scope: []string{"files.read"},
				Status: status, ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-time.Second),
			}); err != nil {
				t.Fatalf("InsertBackchannelRequest: %v", err)
			}
			return c
		}
		want[request(theauth.BackchannelStatusApproved)] = seen{issued: now.Add(-time.Second)}
		request(theauth.BackchannelStatusDenied)
	}

	rows, err := store.UserOAuthGrantEvidence(ctx, user, now, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("UserOAuthGrantEvidence: %v", err)
	}
	got := map[string]seen{}
	for _, r := range rows {
		s := seen{pending: r.Pending}
		if !r.Pending {
			s.issued = r.IssuedAt.UTC()
		}
		got[r.ClientID] = s
	}
	if len(got) != len(want) {
		t.Fatalf("evidence = %+v, want %+v", got, want)
	}
	for c, w := range want {
		if g, ok := got[c]; !ok || g.pending != w.pending || !g.issued.Equal(w.issued) {
			t.Fatalf("evidence for %s = %+v, want %+v", c, g, w)
		}
	}
}
