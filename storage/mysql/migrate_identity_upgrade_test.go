package mysql

import (
	"context"
	"database/sql"
	"os"
	"testing"
)

// TestMigration0053UpgradesOverMixedCaseAndAccentedRows seeds rows as they could stand before
// 0053, then checks that only addresses with upper case letters change and accents are kept.
func TestMigration0053UpgradesOverMixedCaseAndAccentedRows(t *testing.T) {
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
	if err := migrateBefore(ctx, db, "0053"); err != nil {
		t.Fatalf("migrate to before 0053: %v", err)
	}
	seed := map[string]string{
		"Mixed.Case@Upgrade.Example":  "mixed.case@upgrade.example",
		"jos\u00e9@upgrade.example":   "jos\u00e9@upgrade.example",
		"J\u00dcRGEN@upgrade.example": "j\u00fcrgen@upgrade.example",
		"plain@upgrade.example":       "plain@upgrade.example",
	}
	ids := map[string][]byte{}
	n := byte(0)
	for email := range seed {
		n++
		ids[email] = append(make([]byte, 15), n)
		mustExec(t, ctx, db, `INSERT INTO users (id, email) VALUES (?, ?)`, ids[email], email)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("apply 0053 over existing data: %v", err)
	}
	for email, want := range seed {
		var got string
		if err := db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, ids[email]).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%q became %q, want %q", email, got, want)
		}
	}
	// Accented and plain spellings are different addresses afterwards.
	mustExec(t, ctx, db, `INSERT INTO users (id, email) VALUES (?, ?)`, append(make([]byte, 15), 99), "jose@upgrade.example")
}
