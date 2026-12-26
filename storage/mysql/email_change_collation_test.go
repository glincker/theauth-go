package mysql

import (
	"context"
	"database/sql"
	"os"
	"testing"

	driver "github.com/go-sql-driver/mysql"
)

// TestMigration0044PinsAddressCollation migrates a database whose default collation is not the
// MySQL 8 one: the address columns must still compare byte for byte.
func TestMigration0044PinsAddressCollation(t *testing.T) {
	dsn := os.Getenv("THEAUTH_TEST_MYSQL_DSN")
	if os.Getenv("THEAUTH_MYSQL_CONTRACT") != "1" || dsn == "" {
		t.Skip("THEAUTH_MYSQL_CONTRACT=1 and THEAUTH_TEST_MYSQL_DSN required; skipping MySQL collation test")
	}
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	name := cfg.DBName + "_coll"
	mustExec(t, ctx, admin, "DROP DATABASE IF EXISTS `"+name+"`")
	mustExec(t, ctx, admin, "CREATE DATABASE `"+name+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci")
	t.Cleanup(func() { _, _ = admin.ExecContext(ctx, "DROP DATABASE IF EXISTS `"+name+"`") })
	cfg.DBName = name
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := migrateBefore(ctx, db, ""); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for _, c := range [][2]string{
		{"email_changes", "old_email"}, {"email_changes", "new_email"}, {"users", "email"},
		{"magic_links", "email"}, {"oauth_accounts", "provider_user_id"}, {"iot_devices", "spiffe_id"},
	} {
		table, col := c[0], c[1]
		var coll string
		err := db.QueryRowContext(ctx, `SELECT collation_name FROM information_schema.columns
			WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, table, col).Scan(&coll)
		if err != nil || coll != "utf8mb4_0900_bin" {
			t.Fatalf("%s collation = %q (%v), want utf8mb4_0900_bin", col, coll, err)
		}
	}
}
