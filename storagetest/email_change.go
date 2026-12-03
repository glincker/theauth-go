package storagetest

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// EmailChangeSuiteStorage is the storage RunEmailChange needs. Every in tree store satisfies it.
type EmailChangeSuiteStorage interface {
	theauth.UserStorage
	theauth.MagicLinkStorage
	theauth.PasswordStorage
	theauth.OrganizationStorage
	theauth.SAMLStorage
	theauth.SCIMStorage
	theauth.EmailChangeStorage
}

// RunEmailChange runs the contract behind Config.EmailChange: one pending change per user, single
// use tokens, an atomic address swap arbitrated by the unique email constraint, undo records that
// reserve the old address and detection of externally managed identities. Times are whole seconds.
func RunEmailChange(t *testing.T, store EmailChangeSuiteStorage) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	user := func(t *testing.T, tag string) (theauth.ULID, string) {
		t.Helper()
		addr := "ec-" + tag + "@storagetest.example"
		return mkUser(t, store, addr), addr
	}
	record := func(user theauth.ULID, kind, tag, oldAddr, newAddr string, created time.Time) theauth.EmailChangeRecord {
		return theauth.EmailChangeRecord{
			ID: newID(), UserID: user, Kind: kind, TokenHash: sha256Hash([]byte("ec-" + tag)),
			OldEmail: oldAddr, NewEmail: newAddr, CreatedAt: created, ExpiresAt: created.Add(time.Hour),
		}
	}
	pend := func(t *testing.T, user theauth.ULID, tag, oldAddr, newAddr string) theauth.EmailChangeRecord {
		t.Helper()
		r := record(user, theauth.EmailChangeKindConfirm, tag, oldAddr, newAddr, now)
		if err := store.CreateEmailChange(ctx, r); err != nil {
			t.Fatalf("CreateEmailChange: %v", err)
		}
		return r
	}
	apply := func(t *testing.T, r theauth.EmailChangeRecord, undoTag string, at time.Time) theauth.EmailChangeRecord {
		t.Helper()
		undo := record(r.UserID, theauth.EmailChangeKindUndo, undoTag, r.OldEmail, r.NewEmail, at)
		if _, err := store.ApplyEmailChange(ctx, r.TokenHash, at, &undo); err != nil {
			t.Fatalf("ApplyEmailChange: %v", err)
		}
		return undo
	}
	emailOf := func(t *testing.T, id theauth.ULID) string {
		t.Helper()
		u, err := store.UserByID(ctx, id)
		if err != nil {
			t.Fatalf("UserByID: %v", err)
		}
		return u.Email
	}
	missing := func(t *testing.T, label string, err error) {
		t.Helper()
		if !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("%s = %v, want ErrStorageNotFound", label, err)
		}
	}

	t.Run("RoundTripAndReplace", func(t *testing.T) {
		id, addr := user(t, "rt")
		other, otherAddr := user(t, "rt-other")
		kept := pend(t, other, "rt-other", otherAddr, "ec-rt-other-new@storagetest.example")
		first := pend(t, id, "rt-1", addr, "ec-rt-new@storagetest.example")
		got, err := store.EmailChangeByTokenHash(ctx, first.TokenHash)
		if err != nil {
			t.Fatalf("EmailChangeByTokenHash: %v", err)
		}
		if got.ID != first.ID || got.UserID != id || got.Kind != first.Kind || !bytes.Equal(got.TokenHash, first.TokenHash) ||
			got.OldEmail != first.OldEmail || got.NewEmail != first.NewEmail || !got.CreatedAt.Equal(now) ||
			!got.ExpiresAt.Equal(first.ExpiresAt) || got.UsedAt != nil {
			t.Fatalf("fields not kept: %+v", got)
		}
		second := pend(t, id, "rt-2", addr, "ec-rt-newer@storagetest.example")
		_, err = store.EmailChangeByTokenHash(ctx, first.TokenHash)
		missing(t, "replaced pending change", err)
		for _, r := range []theauth.EmailChangeRecord{second, kept} {
			if _, err := store.EmailChangeByTokenHash(ctx, r.TokenHash); err != nil {
				t.Fatalf("pending change lost: %v", err)
			}
		}
		_, err = store.EmailChangeByTokenHash(ctx, sha256Hash([]byte("ec-nope")))
		missing(t, "unknown hash", err)
	})

	t.Run("ConcurrentCreateKeepsOne", func(t *testing.T) {
		id, addr := user(t, "cc")
		recs := make([]theauth.EmailChangeRecord, 8)
		var wg sync.WaitGroup
		for i := range recs {
			recs[i] = record(id, theauth.EmailChangeKindConfirm, "cc-"+newID().String(), addr, "ec-cc-new@storagetest.example", now)
			wg.Add(1)
			go func(r theauth.EmailChangeRecord) {
				defer wg.Done()
				if err := store.CreateEmailChange(ctx, r); err != nil {
					t.Errorf("CreateEmailChange: %v", err)
				}
			}(recs[i])
		}
		wg.Wait()
		live := 0
		for _, r := range recs {
			if _, err := store.EmailChangeByTokenHash(ctx, r.TokenHash); err == nil {
				live++
			}
		}
		if live != 1 {
			t.Fatalf("pending changes = %d, want 1", live)
		}
	})

	t.Run("ApplyChangesAddressAndPurges", func(t *testing.T) {
		id, addr := user(t, "ap")
		next := "ec-ap-new@storagetest.example"
		if err := store.CreatePasswordResetToken(ctx, theauth.PasswordResetToken{ID: newID(), UserID: id, TokenHash: sha256Hash([]byte("ec-ap-reset")), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		for _, a := range []string{addr, next, "ec-ap-bystander@storagetest.example"} {
			if err := store.CreateMagicLink(ctx, theauth.MagicLink{ID: newID(), Email: a, TokenHash: sha256Hash([]byte("ec-ml-" + a)), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		r := pend(t, id, "ap", addr, next)
		undo := record(id, theauth.EmailChangeKindUndo, "ap-undo", addr, next, now)
		got, err := store.ApplyEmailChange(ctx, r.TokenHash, now.Add(time.Minute), &undo)
		if err != nil || got.ID != r.ID || got.UsedAt == nil {
			t.Fatalf("ApplyEmailChange = %+v, %v", got, err)
		}
		u, err := store.UserByEmail(ctx, next)
		if err != nil || u.ID != id || u.EmailVerifiedAt == nil {
			t.Fatalf("new address = %+v, %v", u, err)
		}
		_, err = store.UserByEmail(ctx, addr)
		missing(t, "old address", err)
		if _, err := store.EmailChangeByTokenHash(ctx, undo.TokenHash); err != nil {
			t.Fatalf("undo record not stored: %v", err)
		}
		_, err = store.ConsumePasswordResetToken(ctx, sha256Hash([]byte("ec-ap-reset")))
		missing(t, "reset token", err)
		for _, a := range []string{addr, next} {
			_, err = store.ConsumeMagicLink(ctx, sha256Hash([]byte("ec-ml-"+a)))
			missing(t, "magic link", err)
		}
		if _, err = store.ConsumeMagicLink(ctx, sha256Hash([]byte("ec-ml-ec-ap-bystander@storagetest.example"))); err != nil {
			t.Fatalf("unrelated magic link removed: %v", err)
		}
		_, err = store.ApplyEmailChange(ctx, r.TokenHash, now.Add(time.Minute), nil)
		missing(t, "reuse", err)
	})

	t.Run("ApplyRefusals", func(t *testing.T) {
		id, addr := user(t, "rf")
		r := pend(t, id, "rf", addr, "ec-rf-new@storagetest.example")
		for _, at := range []time.Time{r.ExpiresAt, r.ExpiresAt.Add(time.Second)} {
			_, err := store.ApplyEmailChange(ctx, r.TokenHash, at, nil)
			missing(t, "expired", err)
		}
		stale := pend(t, id, "rf-stale", "ec-rf-was@storagetest.example", "ec-rf-new@storagetest.example")
		_, err := store.ApplyEmailChange(ctx, stale.TokenHash, now, nil)
		missing(t, "address moved on", err)
		undo := pend(t, id, "rf-kind", addr, "ec-rf-new@storagetest.example")
		_, _, err = store.RevertEmailChange(ctx, undo.TokenHash, now)
		missing(t, "confirm token used as undo", err)
		if emailOf(t, id) != addr {
			t.Fatal("a refused change moved the address")
		}
	})

	t.Run("TakenAddressRollsBack", func(t *testing.T) {
		id, addr := user(t, "tk")
		_, taken := user(t, "tk-holder")
		// The unique constraint folds case.
		r := pend(t, id, "tk", addr, "EC-TK-HOLDER@storagetest.example")
		undo := record(id, theauth.EmailChangeKindUndo, "tk-undo", addr, taken, now)
		if _, err := store.ApplyEmailChange(ctx, r.TokenHash, now, &undo); !errors.Is(err, theauth.ErrEmailChangeAddressTaken) {
			t.Fatalf("taken address = %v, want ErrEmailChangeAddressTaken", err)
		}
		if emailOf(t, id) != addr {
			t.Fatal("address moved")
		}
		got, err := store.EmailChangeByTokenHash(ctx, r.TokenHash)
		if err != nil || got.UsedAt != nil {
			t.Fatalf("pending change after rollback = %+v, %v", got, err)
		}
		_, err = store.EmailChangeByTokenHash(ctx, undo.TokenHash)
		missing(t, "undo of a failed change", err)
	})

	t.Run("RacingAppliesOneWins", func(t *testing.T) {
		id, addr := user(t, "race")
		r := pend(t, id, "race", addr, "ec-race-new@storagetest.example")
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				undo := record(id, theauth.EmailChangeKindUndo, "race-"+newID().String(), addr, r.NewEmail, now)
				_, err := store.ApplyEmailChange(ctx, r.TokenHash, now, &undo)
				switch {
				case err == nil:
					wins.Add(1)
				case !errors.Is(err, theauth.ErrStorageNotFound):
					t.Errorf("ApplyEmailChange: %v", err)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("applied %d times, want 1", wins.Load())
		}
	})

	t.Run("TwoUsersRaceForOneAddress", func(t *testing.T) {
		a, aAddr := user(t, "two-a")
		b, bAddr := user(t, "two-b")
		target := "ec-two-target@storagetest.example"
		recs := []theauth.EmailChangeRecord{pend(t, a, "two-a", aAddr, target), pend(t, b, "two-b", bAddr, target)}
		var wins atomic.Int32
		var wg sync.WaitGroup
		for _, r := range recs {
			wg.Add(1)
			go func(r theauth.EmailChangeRecord) {
				defer wg.Done()
				if _, err := store.ApplyEmailChange(ctx, r.TokenHash, now, nil); err == nil {
					wins.Add(1)
				}
			}(r)
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("winners = %d, want 1", wins.Load())
		}
	})

	t.Run("RevertRestoresAndCancelsLaterLinks", func(t *testing.T) {
		id, a := user(t, "rv")
		b, c := "ec-rv-b@storagetest.example", "ec-rv-c@storagetest.example"
		first := apply(t, pend(t, id, "rv-1", a, b), "rv-undo-1", now)
		second := apply(t, pend(t, id, "rv-2", b, c), "rv-undo-2", now.Add(time.Minute))
		pending := pend(t, id, "rv-3", c, "ec-rv-d@storagetest.example")
		if err := store.CreatePasswordResetToken(ctx, theauth.PasswordResetToken{ID: newID(), UserID: id, TokenHash: sha256Hash([]byte("ec-rv-reset")), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateMagicLink(ctx, theauth.MagicLink{ID: newID(), Email: c, TokenHash: sha256Hash([]byte("ec-rv-ml")), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		got, previous, err := store.RevertEmailChange(ctx, first.TokenHash, now.Add(2*time.Minute))
		if err != nil || got.ID != first.ID || previous != c || got.UsedAt == nil {
			t.Fatalf("RevertEmailChange = %+v, %q, %v", got, previous, err)
		}
		if emailOf(t, id) != a {
			t.Fatalf("address = %q, want %q", emailOf(t, id), a)
		}
		for _, r := range []theauth.EmailChangeRecord{second, pending} {
			_, err = store.EmailChangeByTokenHash(ctx, r.TokenHash)
			missing(t, "later link", err)
		}
		_, _, err = store.RevertEmailChange(ctx, first.TokenHash, now.Add(2*time.Minute))
		missing(t, "reuse", err)
		_, err = store.ConsumePasswordResetToken(ctx, sha256Hash([]byte("ec-rv-reset")))
		missing(t, "reset token", err)
		_, err = store.ConsumeMagicLink(ctx, sha256Hash([]byte("ec-rv-ml")))
		missing(t, "magic link", err)
	})

	t.Run("RevertRestoresTheVerifiedState", func(t *testing.T) {
		was := now.Add(-48 * time.Hour)
		for tag, verified := range map[string]*time.Time{"vs-yes": &was, "vs-no": nil} {
			id, a := user(t, tag)
			r := pend(t, id, tag, a, "ec-"+tag+"-b@storagetest.example")
			undo := record(id, theauth.EmailChangeKindUndo, tag+"-undo", a, r.NewEmail, now)
			undo.OldEmailVerifiedAt = verified
			asked := now.Add(-time.Hour)
			undo.RequestedAt = &asked
			if _, err := store.ApplyEmailChange(ctx, r.TokenHash, now, &undo); err != nil {
				t.Fatalf("ApplyEmailChange: %v", err)
			}
			got, err := store.EmailChangeByTokenHash(ctx, undo.TokenHash)
			if err != nil || !sameTime(got.OldEmailVerifiedAt, verified) || !sameTime(got.RequestedAt, &asked) {
				t.Fatalf("stored verified state = %+v, %v", got, err)
			}
			if _, _, err := store.RevertEmailChange(ctx, undo.TokenHash, now.Add(time.Minute)); err != nil {
				t.Fatalf("RevertEmailChange: %v", err)
			}
			u, err := store.UserByID(ctx, id)
			if err != nil || !sameTime(u.EmailVerifiedAt, verified) {
				t.Fatalf("%s: verified at = %v, want %v (%v)", tag, u.EmailVerifiedAt, verified, err)
			}
		}
	})

	t.Run("DeletePendingKeepsEverythingElse", func(t *testing.T) {
		id, a := user(t, "dp")
		other, otherAddr := user(t, "dp-other")
		undo := apply(t, pend(t, id, "dp-1", a, "ec-dp-b@storagetest.example"), "dp-undo", now)
		pending := record(id, theauth.EmailChangeKindConfirm, "dp-2", "ec-dp-b@storagetest.example", "ec-dp-c@storagetest.example", now)
		pending.SessionID = newID()
		if err := store.CreateEmailChange(ctx, pending); err != nil {
			t.Fatal(err)
		}
		got, err := store.EmailChangeByTokenHash(ctx, pending.TokenHash)
		if err != nil || got.SessionID != pending.SessionID {
			t.Fatalf("session id not kept: %+v, %v", got, err)
		}
		kept := pend(t, other, "dp-other", otherAddr, "ec-dp-d@storagetest.example")
		n, err := store.DeletePendingEmailChanges(ctx, id)
		if err != nil || n != 1 {
			t.Fatalf("DeletePendingEmailChanges = %d, %v", n, err)
		}
		_, err = store.EmailChangeByTokenHash(ctx, pending.TokenHash)
		missing(t, "pending change", err)
		for _, r := range []theauth.EmailChangeRecord{undo, kept} {
			if _, err := store.EmailChangeByTokenHash(ctx, r.TokenHash); err != nil {
				t.Fatalf("unrelated record removed: %v", err)
			}
		}
		if n, err := store.DeletePendingEmailChanges(ctx, id); err != nil || n != 0 {
			t.Fatalf("second delete = %d, %v", n, err)
		}
	})

	t.Run("CancelUndoByCurrentAddress", func(t *testing.T) {
		id, a := user(t, "cu")
		b, c := "ec-cu-b@storagetest.example", "ec-cu-c@storagetest.example"
		other, otherAddr := user(t, "cu-other")
		first := apply(t, pend(t, id, "cu-1", a, b), "cu-undo-1", now)
		second := apply(t, pend(t, id, "cu-2", b, c), "cu-undo-2", now)
		theirs := apply(t, pend(t, other, "cu-o", otherAddr, "ec-cu-other-new@storagetest.example"), "cu-undo-o", now)
		pending := pend(t, id, "cu-3", c, a)
		cancel := func(user theauth.ULID, addr string, at time.Time) int {
			t.Helper()
			removed, err := store.CancelEmailChangeUndos(ctx, user, addr, at)
			if err != nil {
				t.Fatalf("CancelEmailChangeUndos: %v", err)
			}
			for _, r := range removed {
				// The caller mails the holder of each removed link.
				if r.UserID != user || r.Kind != theauth.EmailChangeKindUndo || r.OldEmail != b || r.ID != second.ID {
					t.Fatalf("removed record = %+v", r)
				}
			}
			return len(removed)
		}
		if cancel(other, c, now) != 0 || cancel(id, c, second.ExpiresAt) != 0 {
			t.Fatal("cancelled another user's or an expired record")
		}
		if n := cancel(id, "EC-CU-C@storagetest.example", now); n != 1 {
			t.Fatalf("cancelled %d, want 1", n)
		}
		_, err := store.EmailChangeByTokenHash(ctx, second.TokenHash)
		missing(t, "cancelled record", err)
		for _, r := range []theauth.EmailChangeRecord{first, theirs, pending} {
			if _, err := store.EmailChangeByTokenHash(ctx, r.TokenHash); err != nil {
				t.Fatalf("unrelated record removed: %v", err)
			}
		}
		if _, _, err := store.RevertEmailChange(ctx, first.TokenHash, now); err != nil {
			t.Fatal(err)
		}
		if n := cancel(id, b, now); n != 0 {
			t.Fatalf("a used record counted: %d", n)
		}
	})

	t.Run("RevertKeepsEarlierLinks", func(t *testing.T) {
		id, a := user(t, "ke")
		b, c := "ec-ke-b@storagetest.example", "ec-ke-c@storagetest.example"
		first := apply(t, pend(t, id, "ke-1", a, b), "ke-undo-1", now)
		second := apply(t, pend(t, id, "ke-2", b, c), "ke-undo-2", now.Add(time.Minute))
		if _, _, err := store.RevertEmailChange(ctx, second.TokenHash, now.Add(2*time.Minute)); err != nil {
			t.Fatalf("revert second: %v", err)
		}
		if _, _, err := store.RevertEmailChange(ctx, first.TokenHash, now.Add(3*time.Minute)); err != nil {
			t.Fatalf("revert first: %v", err)
		}
		if emailOf(t, id) != a {
			t.Fatalf("address = %q", emailOf(t, id))
		}
	})

	t.Run("RevertTakenAndExpired", func(t *testing.T) {
		id, a := user(t, "rt2")
		undo := apply(t, pend(t, id, "rt2", a, "ec-rt2-b@storagetest.example"), "rt2-undo", now)
		_, _, err := store.RevertEmailChange(ctx, undo.TokenHash, undo.ExpiresAt)
		missing(t, "expired undo", err)
		mkUser(t, store, a)
		if _, _, err := store.RevertEmailChange(ctx, undo.TokenHash, now.Add(time.Minute)); !errors.Is(err, theauth.ErrEmailChangeAddressTaken) {
			t.Fatalf("taken old address = %v, want ErrEmailChangeAddressTaken", err)
		}
		if emailOf(t, id) != "ec-rt2-b@storagetest.example" {
			t.Fatal("address moved")
		}
	})

	t.Run("UndoReservesTheOldAddress", func(t *testing.T) {
		id, a := user(t, "rs")
		other, _ := user(t, "rs-other")
		reserved := func(addr string, except theauth.ULID, at time.Time) bool {
			t.Helper()
			ok, err := store.EmailReservedForUndo(ctx, addr, except, at)
			if err != nil {
				t.Fatalf("EmailReservedForUndo: %v", err)
			}
			return ok
		}
		r := pend(t, id, "rs", a, "ec-rs-b@storagetest.example")
		if reserved(a, theauth.ULID{}, now) {
			t.Fatal("a pending change reserved an address")
		}
		undo := apply(t, r, "rs-undo", now)
		if !reserved(a, theauth.ULID{}, now) || !reserved("EC-RS@storagetest.example", other, now) {
			t.Fatal("old address not reserved")
		}
		if reserved(a, id, now) || reserved("ec-rs-b@storagetest.example", theauth.ULID{}, now) || reserved(a, theauth.ULID{}, undo.ExpiresAt) {
			t.Fatal("reservation too wide")
		}
		if _, _, err := store.RevertEmailChange(ctx, undo.TokenHash, now); err != nil {
			t.Fatal(err)
		}
		if reserved(a, theauth.ULID{}, now) {
			t.Fatal("used undo still reserves")
		}
	})

	t.Run("IdentityManaged", func(t *testing.T) {
		managed := func(id theauth.ULID) bool {
			t.Helper()
			ok, err := store.EmailChangeIdentityManaged(ctx, id)
			if err != nil {
				t.Fatalf("EmailChangeIdentityManaged: %v", err)
			}
			return ok
		}
		plain, _ := user(t, "im-plain")
		saml, _ := user(t, "im-saml")
		scimMember, _ := user(t, "im-scim")
		external, externalAddr := user(t, "im-ext")
		if err := store.UpdateUserSCIM(ctx, theauth.User{ID: external, Email: externalAddr, ExternalID: "ext-1"}); err != nil {
			t.Fatal(err)
		}
		plainOrg := mustOrg(t, store, "ec-plain-"+newID().String())
		samlOrg := mustOrg(t, store, "ec-saml-"+newID().String())
		scimOrg := mustOrg(t, store, "ec-scim-"+newID().String())
		mustMember(t, store, plainOrg.ID, plain, "member")
		conn, err := store.InsertSAMLConnection(ctx, theauth.SAMLConnection{ID: newID(), OrganizationID: samlOrg.ID, CreatedAt: now, UpdatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.UpsertSAMLIdentity(ctx, theauth.SAMLIdentity{ID: newID(), ConnectionID: conn.ID, UserID: saml, NameID: "ec-name", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		tok, err := store.InsertSCIMToken(ctx, theauth.SCIMToken{ID: newID(), OrganizationID: scimOrg.ID, TokenHash: sha256Hash([]byte("ec-scim-" + newID().String())), Name: "ec", CreatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		mustMember(t, store, scimOrg.ID, scimMember, "member")
		if managed(plain) || !managed(saml) || !managed(external) || !managed(scimMember) {
			t.Fatalf("managed: plain=%v saml=%v external=%v scim=%v", managed(plain), managed(saml), managed(external), managed(scimMember))
		}
		if err := store.RevokeSCIMTokenByID(ctx, tok.ID, now); err != nil {
			t.Fatal(err)
		}
		if managed(scimMember) {
			t.Fatal("revoked SCIM token still marks members managed")
		}
	})

	t.Run("ExpiredRowsAreSwept", func(t *testing.T) {
		id, a := user(t, "sw")
		other, otherAddr := user(t, "sw-other")
		gone := record(id, theauth.EmailChangeKindConfirm, "sw-gone", a, "ec-sw-b@storagetest.example", now.Add(-3*time.Hour))
		if err := store.CreateEmailChange(ctx, gone); err != nil {
			t.Fatal(err)
		}
		kept := pend(t, other, "sw-kept", otherAddr, "ec-sw-c@storagetest.example")
		n, err := store.DeleteExpiredEmailChanges(ctx, now)
		if err != nil || n < 1 {
			t.Fatalf("DeleteExpiredEmailChanges = %d, %v", n, err)
		}
		_, err = store.EmailChangeByTokenHash(ctx, gone.TokenHash)
		missing(t, "expired row", err)
		if _, err := store.EmailChangeByTokenHash(ctx, kept.TokenHash); err != nil {
			t.Fatalf("live row swept: %v", err)
		}
	})
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
