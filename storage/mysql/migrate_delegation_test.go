package mysql

import (
	"context"
	"database/sql"
	"os"
	"testing"
)

// TestMigration0051UpgradesDuplicateGrants builds the schema as it stood before 0051, fills it with
// the duplicate live grants it allowed, applies 0051 twice and checks what stays live.
func TestMigration0051UpgradesDuplicateGrants(t *testing.T) {
	dsn := os.Getenv("THEAUTH_TEST_MYSQL_DSN")
	if os.Getenv("THEAUTH_MYSQL_CONTRACT") != "1" || dsn == "" {
		t.Skip("THEAUTH_MYSQL_CONTRACT=1 and THEAUTH_TEST_MYSQL_DSN required; skipping MySQL upgrade test")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	resetSchema(t, ctx, db)
	if err := migrateBefore(ctx, db, "0051"); err != nil {
		t.Fatalf("migrate up to 0051: %v", err)
	}

	id := func(n byte) []byte { return append(make([]byte, 15), n) }
	user, agent := id(1), id(2)
	mustExec(t, ctx, db, `INSERT INTO users (id, email) VALUES (?, ?)`, user, "g@upgrade.example")
	// The agent's client row is not what this test is about, so skip the foreign key for this insert only.
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `SET FOREIGN_KEY_CHECKS = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO agents (id, owner_user_id, name, status, client_id, scope_grant) VALUES (?, ?, 'a', 'active', 'c', '[]')`, agent, user); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `SET FOREIGN_KEY_CHECKS = 1`); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	grant := func(n byte, resource, created string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO delegation_grants (id, user_id, agent_id, scope_grant, resource, max_duration_seconds, created_at)
VALUES (?, ?, ?, '[]', ?, 60, ?)`, id(n), user, agent, resource, created)
		return err
	}
	for _, g := range []struct {
		n                 byte
		resource, created string
	}{
		{11, "https://r.example/a", "2026-01-01 00:00:00"},
		{12, "https://r.example/a", "2026-01-02 00:00:00"},
		{13, "https://r.example/A", "2026-01-01 00:00:00"},
	} {
		if err := grant(g.n, g.resource, g.created); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("applying 0051 over existing data: %v", err)
	}
	mustExec(t, ctx, db, `DELETE FROM `+migrationsLedger+` WHERE version LIKE '0051%'`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("repeating 0051: %v", err)
	}
	for n, want := range map[byte]bool{11: false, 12: true, 13: true} {
		var live bool
		if err := db.QueryRowContext(ctx, `SELECT revoked_at IS NULL FROM delegation_grants WHERE id = ?`, id(n)).Scan(&live); err != nil {
			t.Fatal(err)
		}
		if live != want {
			t.Errorf("grant %d live = %v, want %v", n, live, want)
		}
	}
	if err := grant(14, "https://r.example/a", "2026-01-03 00:00:00"); err == nil || !isMySQL1062(err) {
		t.Errorf("second live grant: %v, want a duplicate key error", err)
	}
}
