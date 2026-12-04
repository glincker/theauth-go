package mysql

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"hash/fnv"
	"io/fs"
	"sort"
	"strings"
)

//go:embed migrations/*.up.sql
var migrationsFS embed.FS

const (
	migrationsDir    = "migrations"
	migrationsLedger = "theauth_schema_migrations"
)

// Migrate applies embedded up migrations not yet in theauth_schema_migrations, in version
// order, under a GET_LOCK advisory lock so replicas do not race on first boot. Call it
// before constructing a Store.
func Migrate(ctx context.Context, db *sql.DB) error {
	return migrateBefore(ctx, db, "")
}

// migrateBefore is Migrate that stops before the migration whose version equals stopBefore (an empty
// stopBefore applies everything). Tests use it to build a database as an older release left it and
// then run the real upgrade over existing data.
func migrateBefore(ctx context.Context, db *sql.DB, stopBefore string) error {
	files, err := loadMigrationFiles()
	if err != nil {
		return fmt.Errorf("theauth mysql migrate: load embedded migrations: %w", err)
	}

	// One connection throughout: the lock and the session variables a migration prepares live there.
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("theauth mysql migrate: connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	lockName := advisoryLockName("theauth-go-mysql.migrate")
	if err := acquireMySQLLock(ctx, conn, lockName); err != nil {
		return err
	}
	defer func() { _ = releaseMySQLLock(context.WithoutCancel(ctx), conn, lockName) }()

	ensureSQL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		version    VARCHAR(255) PRIMARY KEY,
		applied_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
	)`, migrationsLedger)
	if _, err := conn.ExecContext(ctx, ensureSQL); err != nil {
		return fmt.Errorf("ensure ledger table: %w", err)
	}

	applied, err := loadApplied(ctx, conn)
	if err != nil {
		return fmt.Errorf("load applied versions: %w", err)
	}

	for _, f := range files {
		if stopBefore != "" && strings.HasPrefix(f.version, stopBefore) {
			break
		}
		if _, ok := applied[f.version]; ok {
			continue
		}
		// Some MySQL drivers reject multi-statement exec, so split on semicolons first.
		stmts := splitStatements(f.body)
		for _, stmt := range stmts {
			if _, err := conn.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("apply migration %s: %w", f.version, err)
			}
		}
		if _, err := conn.ExecContext(ctx,
			fmt.Sprintf(`INSERT IGNORE INTO %s (version) VALUES (?)`, migrationsLedger),
			f.version,
		); err != nil {
			return fmt.Errorf("record migration %s: %w", f.version, err)
		}
	}
	return nil
}

// splitStatements splits a SQL file on semicolons after stripping full-line comments, since
// a "--" comment may itself contain a semicolon.
func splitStatements(body string) []string {
	lines := strings.Split(body, "\n")
	var cleaned []string
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		cleaned = append(cleaned, l)
	}

	parts := strings.Split(strings.Join(cleaned, "\n"), ";")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

type migrationFile struct {
	version string
	body    string
}

func loadMigrationFiles() ([]migrationFile, error) {
	entries, err := fs.ReadDir(migrationsFS, migrationsDir)
	if err != nil {
		return nil, err
	}
	out := make([]migrationFile, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".up.sql") {
			continue
		}
		body, err := fs.ReadFile(migrationsFS, migrationsDir+"/"+name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		version := strings.TrimSuffix(name, ".up.sql")
		out = append(out, migrationFile{version: version, body: string(body)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

func loadApplied(ctx context.Context, db *sql.Conn) (map[string]struct{}, error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf(`SELECT version FROM %s`, migrationsLedger))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]struct{})
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = struct{}{}
	}
	return out, rows.Err()
}

// advisoryLockName derives a short deterministic lock key so instances sharing a server do
// not collide with other application locks.
func advisoryLockName(name string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(name))
	return fmt.Sprintf("theauth_%d", h.Sum64())
}

func acquireMySQLLock(ctx context.Context, db *sql.Conn, name string) error {
	var result sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT GET_LOCK(?, 30)`, name).Scan(&result); err != nil {
		return fmt.Errorf("GET_LOCK(%s): %w", name, err)
	}
	if !result.Valid || result.Int64 != 1 {
		return fmt.Errorf("GET_LOCK(%s): could not acquire lock (timeout or error)", name)
	}
	return nil
}

func releaseMySQLLock(ctx context.Context, db *sql.Conn, name string) error {
	_, err := db.ExecContext(ctx, `SELECT RELEASE_LOCK(?)`, name)
	return err
}
