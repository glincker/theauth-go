package mysql

import (
	"context"
	"database/sql"
	"os"
	"testing"
)

// TestMigration0050UpgradesAndRepeats applies 0050 over existing grants, then runs it again the way a
// partly applied or renumbered copy of it would.
func TestMigration0050UpgradesAndRepeats(t *testing.T) {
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
	if err := migrateBefore(ctx, db, "0050"); err != nil {
		t.Fatalf("migrate up to 0050: %v", err)
	}

	id := func(n byte) []byte { return append(make([]byte, 15), n) }
	mustExec(t, ctx, db, `INSERT INTO users (id, email) VALUES (?, 'a@upgrade.example')`, id(1))
	mustExec(t, ctx, db, `INSERT INTO oauth_clients (id, client_id, client_name, redirect_uris, grant_types, response_types, scope, token_endpoint_auth_method, contacts, owner_kind)
VALUES (?, 'stored', 'stored', '[]', '[]', '[]', '', 'none', '[]', 'anonymous')`, id(2))
	mustExec(t, ctx, db, `INSERT INTO oauth_authorization_codes (code, client_id, user_id, redirect_uri, scope, resource, code_challenge, expires_at)
VALUES ('kept', 'stored', ?, 'https://app.example/cb', '[]', 'r', 'x', NOW(6))`, id(1))

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("applying 0050 over existing data: %v", err)
	}
	mustExec(t, ctx, db, `DELETE FROM `+migrationsLedger+` WHERE version LIKE '0050%'`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("repeating 0050: %v", err)
	}

	var codes, keys int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_authorization_codes WHERE code = 'kept'`).Scan(&codes); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.key_column_usage
WHERE table_schema = DATABASE() AND referenced_table_name = 'oauth_clients' AND table_name <> 'agents'`).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if codes != 1 || keys != 0 {
		t.Fatalf("after upgrade: codes = %d, client foreign keys = %d, want 1 and 0", codes, keys)
	}
}
