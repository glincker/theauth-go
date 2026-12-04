package postgres

import (
	"context"
	"testing"
)

// TestMigration0050Repeats runs 0050 twice, as a database holding a renumbered copy of it would.
func TestMigration0050Repeats(t *testing.T) {
	pool := testPool(t)
	defer pool.Close()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `DELETE FROM `+migrationsLedger+` WHERE version LIKE '0050%'`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("repeating 0050: %v", err)
	}
	var keys int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM pg_constraint
WHERE contype = 'f' AND confrelid = 'oauth_clients'::regclass AND conrelid <> 'agents'::regclass`).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if keys != 0 {
		t.Fatalf("client foreign keys = %d, want 0", keys)
	}
}
