package storagetest

import (
	"context"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// DataExportSuiteStorage is the storage RunDataExport needs. Every in tree store satisfies it.
type DataExportSuiteStorage interface {
	theauth.Storage
	theauth.SAMLIdentityListStorage
	theauth.KnownDeviceStorage
	theauth.KnownDeviceListStorage
	theauth.EmailChangeStorage
	theauth.EmailChangeListStorage
}

// RunDataExport runs the contract behind the list capabilities of Config.DataExport: each returns
// the user's own rows only. Times are whole seconds, which every backend must round-trip.
func RunDataExport(t *testing.T, store DataExportSuiteStorage) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	owner := mkUser(t, store, "dx-owner@storagetest.example")
	other := mkUser(t, store, "dx-other@storagetest.example")
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Run("SAMLIdentities", func(t *testing.T) {
		org, err := store.InsertOrganization(ctx, theauth.Organization{ID: newID(), Name: "dx", Slug: "dx-" + newID().String(), CreatedAt: now, UpdatedAt: now})
		must(t, err)
		conn, err := store.InsertSAMLConnection(ctx, theauth.SAMLConnection{
			ID: newID(), OrganizationID: org.ID, IdPEntityID: "https://idp.example/dx", IdPSSOURL: "https://idp.example/sso",
			IdPX509Cert: "cert", SPEntityID: "sp", CreatedAt: now, UpdatedAt: now,
		})
		must(t, err)
		for i, u := range []theauth.ULID{owner, owner, other} {
			_, err := store.UpsertSAMLIdentity(ctx, theauth.SAMLIdentity{
				ID: newID(), ConnectionID: conn.ID, UserID: u, NameID: "dx-name-" + string(rune('a'+i)),
				NameIDFormat: "persistent", CreatedAt: now.Add(time.Duration(i) * time.Second),
			})
			must(t, err)
		}
		got, err := store.SAMLIdentitiesByUserID(ctx, owner)
		must(t, err)
		if len(got) != 2 || got[0].NameID != "dx-name-a" || got[1].NameID != "dx-name-b" {
			t.Fatalf("identities = %+v", got)
		}
		if got[0].UserID != owner || got[0].ConnectionID != conn.ID || !got[0].CreatedAt.Equal(now) {
			t.Fatalf("identity did not round-trip: %+v", got[0])
		}
		none, err := store.SAMLIdentitiesByUserID(ctx, newID())
		must(t, err)
		if len(none) != 0 {
			t.Fatalf("unknown user has identities: %+v", none)
		}
	})

	t.Run("KnownDevices", func(t *testing.T) {
		first, second := sha256Hash([]byte("dx-dev-1")), sha256Hash([]byte("dx-dev-2"))
		must(t, store.RecordKnownDevice(ctx, owner, first, now))
		must(t, store.RecordKnownDevice(ctx, owner, first, now.Add(time.Hour)))
		must(t, store.RecordKnownDevice(ctx, owner, second, now.Add(time.Minute)))
		must(t, store.RecordKnownDevice(ctx, other, first, now))
		got, err := store.ListKnownDevices(ctx, owner)
		must(t, err)
		if len(got) != 2 || !got[0].FirstSeenAt.Equal(now) || !got[0].LastSeenAt.Equal(now.Add(time.Hour)) ||
			!got[1].FirstSeenAt.Equal(now.Add(time.Minute)) {
			t.Fatalf("devices = %+v", got)
		}
	})

	t.Run("SigninReports", func(t *testing.T) {
		for i, u := range []theauth.ULID{owner, other} {
			must(t, store.CreateSigninReport(ctx, theauth.SigninReportRecord{
				ID: newID(), UserID: u, TokenHash: sha256Hash([]byte("dx-report-" + string(rune('a'+i)))),
				UserAgent: "ua-" + string(rune('a'+i)), IPPrefix: "203.0.113.0/24", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			}))
		}
		got, err := store.ListSigninReports(ctx, owner)
		must(t, err)
		if len(got) != 1 || got[0].UserID != owner || got[0].UserAgent != "ua-a" || got[0].IPPrefix != "203.0.113.0/24" ||
			!got[0].CreatedAt.Equal(now) || !got[0].ExpiresAt.Equal(now.Add(time.Hour)) || got[0].UsedAt != nil {
			t.Fatalf("reports = %+v", got)
		}
	})

	t.Run("PendingEmailChanges", func(t *testing.T) {
		rec := func(u theauth.ULID, kind, tag string, expires time.Time) theauth.EmailChangeRecord {
			return theauth.EmailChangeRecord{
				ID: newID(), UserID: u, Kind: kind, TokenHash: sha256Hash([]byte("dx-ec-" + tag)),
				OldEmail: tag + "-old@storagetest.example", NewEmail: tag + "-new@storagetest.example",
				CreatedAt: now, ExpiresAt: expires,
			}
		}
		must(t, store.CreateEmailChange(ctx, rec(owner, theauth.EmailChangeKindConfirm, "mine", now.Add(time.Hour))))
		must(t, store.CreateEmailChange(ctx, rec(other, theauth.EmailChangeKindConfirm, "theirs", now.Add(time.Hour))))
		got, err := store.ListPendingEmailChanges(ctx, owner, now)
		must(t, err)
		if len(got) != 1 || got[0].NewEmail != "mine-new@storagetest.example" || !got[0].ExpiresAt.Equal(now.Add(time.Hour)) {
			t.Fatalf("pending = %+v", got)
		}
		late, err := store.ListPendingEmailChanges(ctx, owner, now.Add(2*time.Hour))
		must(t, err)
		if len(late) != 0 {
			t.Fatalf("expired change listed: %+v", late)
		}
		// A spent confirm record and the undo record it leaves behind are not pending.
		u, err := store.UserByID(ctx, other)
		must(t, err)
		spend := rec(other, theauth.EmailChangeKindConfirm, "spend", now.Add(time.Hour))
		spend.OldEmail = u.Email
		must(t, store.CreateEmailChange(ctx, spend))
		undo := rec(other, theauth.EmailChangeKindUndo, "spend-undo", now.Add(time.Hour))
		undo.OldEmail, undo.NewEmail = u.Email, spend.NewEmail
		_, err = store.ApplyEmailChange(ctx, spend.TokenHash, now, &undo)
		must(t, err)
		after, err := store.ListPendingEmailChanges(ctx, other, now)
		must(t, err)
		if len(after) != 0 {
			t.Fatalf("spent or undo record listed: %+v", after)
		}
	})

	// A whole export runs every list a section reads against this backend.
	t.Run("Export", func(t *testing.T) {
		a, err := theauth.New(theauth.Config{Storage: store, BaseURL: "https://app.example.com", DataExport: &theauth.DataExportConfig{}})
		must(t, err)
		defer a.Close()
		must(t, store.InsertAuditEvents(ctx, []theauth.AuditEvent{
			{ID: newID(), ActorUserID: &owner, Action: "dx.by", TargetType: "user", TargetID: owner.String(), CreatedAt: now},
			{ID: newID(), ActorUserID: &other, Action: "dx.to", TargetType: "user", TargetID: owner.String(), CreatedAt: now.Add(time.Second)},
			{ID: newID(), ActorUserID: &other, Action: "dx.theirs", TargetType: "user", TargetID: other.String(), CreatedAt: now},
		}))
		out, err := a.ExportUserData(ctx, owner)
		must(t, err)
		for name, v := range out.Sections {
			if _, missing := v.(theauth.DataExportUnavailable); missing {
				t.Errorf("section %s unavailable", name)
			}
		}
		log, ok := out.Sections[theauth.DataExportSectionAuditLogs].(theauth.DataExportAuditLog)
		if !ok || len(log.Events) != 2 || log.Events[0].Action != "dx.to" || log.Events[0].ActorUserID != "other" {
			t.Fatalf("audit = %+v", out.Sections[theauth.DataExportSectionAuditLogs])
		}
	})
}
