package mysql

import (
	"context"
	"database/sql"
	"os"
	"testing"
)

// TestMigration0042RunsAgain checks the connected apps indexes exist and that a run which stopped
// before the ledger row was written can be repeated.
func TestMigration0042RunsAgain(t *testing.T) {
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
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	mustExec(t, ctx, db, `DELETE FROM theauth_schema_migrations WHERE version LIKE '0042%' OR version LIKE '0050%'`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("second run: %v", err)
	}
	for table, index := range map[string]string{
		"oauth_authorization_codes":  "idx_oauth_authorization_codes_user_client",
		"oauth_refresh_tokens":       "idx_oauth_refresh_tokens_user_client",
		"oauth_opaque_access_tokens": "idx_oauth_opaque_access_tokens_jti",
	} {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.statistics
WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, index).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Errorf("%s: missing index %s", table, index)
		}
	}
}
