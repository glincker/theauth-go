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

// PersistentSessionsSuiteStorage is the storage RunPersistentSessions needs.
type PersistentSessionsSuiteStorage interface {
	theauth.UserStorage
	theauth.PersistentSessionStorage
}

// RunPersistentSessions runs the session family contract: conditional rotation, token history,
// revocation and listing. Times are whole seconds, which every backend must round-trip.
func RunPersistentSessions(t *testing.T, store PersistentSessionsSuiteStorage) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	owner := mkUser(t, store, "ps-owner@storagetest.example")
	other := mkUser(t, store, "ps-other@storagetest.example")

	mk := func(t *testing.T, user theauth.ULID, tag string) theauth.SessionFamilyRecord {
		t.Helper()
		f := theauth.SessionFamilyRecord{
			ID: newID(), UserID: user, SessionID: newID(), Generation: 0, ParentGeneration: -1, RerotatedFrom: -1,
			VerifierHash: sha256Hash([]byte(tag)), Method: "password", AuthMethods: []string{"pwd", "otp"},
			AuthTime: now.Add(-time.Minute), UserAgent: "ua-" + tag, IP: "203.0.113.7",
			CreatedAt: now, RotatedAt: now, LastUsedAt: now, IdleTimeout: 30 * 24 * time.Hour, ExpiresAt: now.Add(90 * 24 * time.Hour),
		}
		if err := store.CreateSessionFamily(ctx, f); err != nil {
			t.Fatalf("CreateSessionFamily: %v", err)
		}
		return f
	}
	get := func(t *testing.T, id theauth.ULID) *theauth.SessionFamilyRecord {
		t.Helper()
		f, err := store.SessionFamilyByID(ctx, id)
		if err != nil {
			t.Fatalf("SessionFamilyByID: %v", err)
		}
		return f
	}
	adv := func(f theauth.SessionFamilyRecord, from, parent int64, tag string) theauth.SessionFamilyAdvance {
		return theauth.SessionFamilyAdvance{
			FamilyID: f.ID, FromGeneration: from, ParentGeneration: parent, VerifierHash: sha256Hash([]byte(tag)),
			SessionID: newID(), UserAgent: "ua2", IP: "198.51.100.1", At: now.Add(time.Hour),
			IdleTimeout: 7 * 24 * time.Hour, ExpiresAt: now.Add(80 * 24 * time.Hour),
		}
	}

	t.Run("RoundTrip", func(t *testing.T) {
		f := mk(t, owner, "ps-rt")
		got := get(t, f.ID)
		if got.UserID != owner || got.SessionID != f.SessionID || got.Generation != 0 || got.ParentGeneration != -1 || got.RerotatedFrom != -1 {
			t.Fatalf("ids or generations not kept: %+v", got)
		}
		if !bytes.Equal(got.VerifierHash, f.VerifierHash) || got.Method != "password" || len(got.AuthMethods) != 2 || got.AuthMethods[1] != "otp" {
			t.Fatalf("hash, method or auth methods not kept: %+v", got)
		}
		if !got.CreatedAt.Equal(now) || !got.RotatedAt.Equal(now) || !got.ExpiresAt.Equal(f.ExpiresAt) || !got.AuthTime.Equal(f.AuthTime) {
			t.Fatalf("times not kept to the second: %+v", got)
		}
		if got.IdleTimeout != f.IdleTimeout || got.UserAgent != f.UserAgent || got.IP != f.IP || got.UsedAt != nil || got.RevokedAt != nil {
			t.Fatalf("fields not kept: %+v", got)
		}
		if g, err := store.SessionFamilyTokenGeneration(ctx, f.ID, f.VerifierHash); err != nil || g != 0 {
			t.Fatalf("first token not in history: %d, %v", g, err)
		}
		bs, err := store.SessionFamilyBySessionID(ctx, f.SessionID)
		if err != nil || bs.ID != f.ID {
			t.Fatalf("SessionFamilyBySessionID = %v, %v", bs, err)
		}
	})

	t.Run("NotFound", func(t *testing.T) {
		if _, err := store.SessionFamilyByID(ctx, newID()); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("SessionFamilyByID unknown = %v, want ErrStorageNotFound", err)
		}
		if _, err := store.SessionFamilyBySessionID(ctx, newID()); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("SessionFamilyBySessionID unknown = %v", err)
		}
		f := mk(t, owner, "ps-nf")
		if _, err := store.SessionFamilyTokenGeneration(ctx, f.ID, sha256Hash([]byte("nope"))); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("SessionFamilyTokenGeneration unknown = %v", err)
		}
		if _, err := store.RevokeSessionFamily(ctx, newID(), "x", now); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("RevokeSessionFamily unknown = %v", err)
		}
	})

	t.Run("TokenHistoryIdempotent", func(t *testing.T) {
		f := mk(t, owner, "ps-th")
		tok := theauth.SessionFamilyToken{FamilyID: f.ID, VerifierHash: sha256Hash([]byte("ps-th-1")), Generation: 1, CreatedAt: now}
		for range 2 {
			if err := store.AddSessionFamilyToken(ctx, tok); err != nil {
				t.Fatalf("AddSessionFamilyToken: %v", err)
			}
		}
		// A different hash for the same generation is allowed: a losing racer leaves one behind.
		if err := store.AddSessionFamilyToken(ctx, theauth.SessionFamilyToken{FamilyID: f.ID, VerifierHash: sha256Hash([]byte("ps-th-1b")), Generation: 1, CreatedAt: now}); err != nil {
			t.Fatalf("AddSessionFamilyToken second hash: %v", err)
		}
		if g, err := store.SessionFamilyTokenGeneration(ctx, f.ID, tok.VerifierHash); err != nil || g != 1 {
			t.Fatalf("history lookup = %d, %v", g, err)
		}
		g2 := mk(t, owner, "ps-th-other")
		if _, err := store.SessionFamilyTokenGeneration(ctx, g2.ID, tok.VerifierHash); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("history leaked across families: %v", err)
		}
	})

	t.Run("AdvanceConditional", func(t *testing.T) {
		f := mk(t, owner, "ps-adv")
		if ok, err := store.AdvanceSessionFamily(ctx, adv(f, 3, 2, "ps-adv-x")); err != nil || ok {
			t.Fatalf("advance from wrong generation = %v, %v", ok, err)
		}
		in := adv(f, 0, 0, "ps-adv-1")
		if ok, err := store.AdvanceSessionFamily(ctx, in); err != nil || !ok {
			t.Fatalf("advance = %v, %v", ok, err)
		}
		got := get(t, f.ID)
		if got.Generation != 1 || got.ParentGeneration != 0 || got.SessionID != in.SessionID || !bytes.Equal(got.VerifierHash, in.VerifierHash) {
			t.Fatalf("advance not applied: %+v", got)
		}
		if !got.RotatedAt.Equal(in.At) || !got.LastUsedAt.Equal(in.At) || got.IdleTimeout != in.IdleTimeout || !got.ExpiresAt.Equal(in.ExpiresAt) || got.UserAgent != "ua2" || got.IP != in.IP {
			t.Fatalf("advance fields: %+v", got)
		}
		if got.RerotatedFrom != -1 || !got.CreatedAt.Equal(now) {
			t.Fatalf("advance touched RerotatedFrom or CreatedAt: %+v", got)
		}
		if ok, _ := store.AdvanceSessionFamily(ctx, in); ok {
			t.Fatal("second advance from the same generation applied")
		}
		// The session the family held before the advance still finds it.
		if bs, err := store.SessionFamilyBySessionID(ctx, f.SessionID); err != nil || bs.ID != f.ID {
			t.Fatalf("lookup by previous session = %v, %v", bs, err)
		}
	})

	t.Run("AdvanceRerotateOnce", func(t *testing.T) {
		f := mk(t, owner, "ps-rr")
		if ok, _ := store.AdvanceSessionFamily(ctx, adv(f, 0, 0, "ps-rr-1")); !ok {
			t.Fatal("first advance failed")
		}
		in := adv(f, 1, 0, "ps-rr-2")
		in.Rerotate = true
		if ok, err := store.AdvanceSessionFamily(ctx, in); err != nil || !ok {
			t.Fatalf("rerotate = %v, %v", ok, err)
		}
		if got := get(t, f.ID); got.RerotatedFrom != 0 || got.Generation != 2 || got.ParentGeneration != 0 {
			t.Fatalf("rerotate fields: %+v", got)
		}
		again := adv(f, 2, 0, "ps-rr-3")
		again.Rerotate = true
		if ok, _ := store.AdvanceSessionFamily(ctx, again); ok {
			t.Fatal("second rerotation from the same parent applied")
		}
	})

	t.Run("AdvanceConcurrentSingleWinner", func(t *testing.T) {
		f := mk(t, owner, "ps-race")
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				in := adv(f, 0, 0, "ps-race-"+string(rune('a'+i)))
				ok, err := store.AdvanceSessionFamily(ctx, in)
				if err != nil {
					t.Errorf("advance: %v", err)
				}
				if ok {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("%d concurrent advances applied, want 1", wins.Load())
		}
		if get(t, f.ID).Generation != 1 {
			t.Fatal("generation did not step exactly once")
		}
	})

	t.Run("MarkUsed", func(t *testing.T) {
		f := mk(t, owner, "ps-used")
		at := now.Add(2 * time.Hour)
		if err := store.MarkSessionFamilyUsed(ctx, f.SessionID, at); err != nil {
			t.Fatalf("MarkSessionFamilyUsed: %v", err)
		}
		if err := store.MarkSessionFamilyUsed(ctx, f.SessionID, at.Add(time.Hour)); err != nil {
			t.Fatalf("MarkSessionFamilyUsed again: %v", err)
		}
		got := get(t, f.ID)
		if got.UsedAt == nil || !got.UsedAt.Equal(at) || !got.LastUsedAt.Equal(at) {
			t.Fatalf("UsedAt = %v LastUsedAt = %v, want first mark %v", got.UsedAt, got.LastUsedAt, at)
		}
		if err := store.MarkSessionFamilyUsed(ctx, newID(), at); err != nil {
			t.Fatalf("MarkSessionFamilyUsed unknown session: %v", err)
		}
		if ok, _ := store.AdvanceSessionFamily(ctx, adv(*got, 0, 0, "ps-used-1")); !ok {
			t.Fatal("advance failed")
		}
		if get(t, f.ID).UsedAt != nil {
			t.Fatal("advance did not clear UsedAt")
		}
	})

	t.Run("Rebind", func(t *testing.T) {
		f := mk(t, owner, "ps-rebind")
		to := newID()
		if ok, _ := store.RebindSessionFamily(ctx, f.ID, newID(), to); ok {
			t.Fatal("rebind from a wrong session applied")
		}
		if ok, err := store.RebindSessionFamily(ctx, f.ID, f.SessionID, to); err != nil || !ok {
			t.Fatalf("rebind = %v, %v", ok, err)
		}
		if get(t, f.ID).SessionID != to {
			t.Fatal("rebind not applied")
		}
		if bs, err := store.SessionFamilyBySessionID(ctx, f.SessionID); err != nil || bs.ID != f.ID {
			t.Fatalf("lookup by session before rebind = %v, %v", bs, err)
		}
	})

	t.Run("RevokeKeepsFirstReason", func(t *testing.T) {
		f := mk(t, owner, "ps-rev")
		got, err := store.RevokeSessionFamily(ctx, f.ID, "logout", now)
		if err != nil || got.RevokedAt == nil || got.RevokeReason != "logout" || got.SessionID != f.SessionID {
			t.Fatalf("revoke = %+v, %v", got, err)
		}
		got, err = store.RevokeSessionFamily(ctx, f.ID, "reuse", now.Add(time.Hour))
		if err != nil || got.RevokeReason != "logout" || !got.RevokedAt.Equal(now) {
			t.Fatalf("second revoke overwrote: %+v, %v", got, err)
		}
		if ok, _ := store.AdvanceSessionFamily(ctx, adv(f, 0, 0, "ps-rev-1")); ok {
			t.Fatal("advance applied to a revoked family")
		}
		if ok, _ := store.RebindSessionFamily(ctx, f.ID, f.SessionID, newID()); ok {
			t.Fatal("rebind applied to a revoked family")
		}
	})

	t.Run("RevokeUserExceptKeep", func(t *testing.T) {
		u := mkUser(t, store, "ps-ru@storagetest.example")
		keep := mk(t, u, "ps-ru-keep")
		a := mk(t, u, "ps-ru-a")
		b := mk(t, u, "ps-ru-b")
		theirs := mk(t, other, "ps-ru-theirs")
		rows, err := store.RevokeUserSessionFamilies(ctx, u, keep.SessionID, "password_changed", now)
		if err != nil || len(rows) != 2 {
			t.Fatalf("RevokeUserSessionFamilies = %d, %v; want 2", len(rows), err)
		}
		for _, f := range []theauth.SessionFamilyRecord{a, b} {
			if g := get(t, f.ID); g.RevokedAt == nil || g.RevokeReason != "password_changed" {
				t.Fatalf("family %s not revoked", f.ID)
			}
		}
		if get(t, keep.ID).RevokedAt != nil || get(t, theirs.ID).RevokedAt != nil {
			t.Fatal("kept or foreign family revoked")
		}
		rows, err = store.RevokeUserSessionFamilies(ctx, u, theauth.ULID{}, "all", now)
		if err != nil || len(rows) != 1 || rows[0].ID != keep.ID {
			t.Fatalf("revoke all = %v, %v; want only the kept family", rows, err)
		}
	})

	t.Run("ForgetRenameList", func(t *testing.T) {
		u := mkUser(t, store, "ps-list@storagetest.example")
		older := mk(t, u, "ps-list-old")
		{
			f := mk(t, u, "ps-list-tmp")
			_, _ = store.RevokeSessionFamily(ctx, f.ID, "x", now)
		}
		newer := mk(t, u, "ps-list-new")
		if err := store.CreateSessionFamily(ctx, func() theauth.SessionFamilyRecord {
			f := newer
			f.ID, f.SessionID, f.VerifierHash, f.CreatedAt = newID(), newID(), sha256Hash([]byte("ps-list-newest")), now.Add(time.Minute)
			newer = f
			return f
		}()); err != nil {
			t.Fatal(err)
		}
		if ok, err := store.ForgetSessionFamily(ctx, older.ID, now); err != nil || !ok {
			t.Fatalf("forget = %v, %v", ok, err)
		}
		if err := store.RenameSessionFamily(ctx, older.ID, "Work laptop"); err != nil {
			t.Fatalf("rename: %v", err)
		}
		rows, err := store.ListUserSessionFamilies(ctx, u)
		if err != nil || len(rows) != 3 {
			t.Fatalf("list = %d, %v; want 3 unrevoked", len(rows), err)
		}
		if rows[0].ID != newer.ID {
			t.Fatalf("list not newest first: %s", rows[0].ID)
		}
		for _, r := range rows {
			if r.ID == older.ID && (r.ForgottenAt == nil || r.Label != "Work laptop") {
				t.Fatalf("forget or rename not kept: %+v", r)
			}
		}
		if ok, _ := store.AdvanceSessionFamily(ctx, adv(older, 0, 0, "ps-list-x")); ok {
			t.Fatal("advance applied to a forgotten family")
		}
	})
}
