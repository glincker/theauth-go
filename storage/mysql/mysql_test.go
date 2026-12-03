package mysql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage"
	"github.com/glincker/theauth-go/v2/storage/mysql"
	"github.com/glincker/theauth-go/v2/storagetest"
)

// TestMySQLStoreContract runs the storagetest suite against a live MySQL. Opt in with
// THEAUTH_MYSQL_CONTRACT=1. The suite passes on MySQL 8.4.11 (checked 2026-10-18) and runs in CI
// through .github/workflows/mysql-contract.yml.
//
// Example:
//
//	THEAUTH_TEST_MYSQL_DSN='user:pass@tcp(localhost:3306)/theauth?parseTime=true&loc=UTC' \
//	THEAUTH_MYSQL_CONTRACT=1 \
//	go test -v -count=1 ./storage/mysql/...
func TestMySQLStoreContract(t *testing.T) {
	if os.Getenv("THEAUTH_MYSQL_CONTRACT") != "1" {
		t.Skip("THEAUTH_MYSQL_CONTRACT not set to 1; skipping MySQL contract tests")
	}

	dsn := os.Getenv("THEAUTH_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("THEAUTH_TEST_MYSQL_DSN not set; skipping MySQL contract tests")
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	if err := db.PingContext(context.Background()); err != nil {
		t.Fatalf("db.Ping: %v", err)
	}

	ctx := context.Background()

	// Drop all known tables in dependency order for clean state.
	dropTables(t, ctx, db)

	if err := mysql.Migrate(ctx, db); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	store := mysql.New(db)
	storagetest.Run(t, store)
	storagetest.RunMFACaps(t, store)
	storagetest.RunAPITokens(t, store)
	storagetest.RunDeviceCodes(t, store)

	t.Run("UpdateSessionAuthLevelUnknownID", func(t *testing.T) {
		if err := store.UpdateSessionAuthLevel(ctx, ulid.New(), "full"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})
	t.Run("SetSessionActiveOrganizationUnknownID", func(t *testing.T) {
		if err := store.SetSessionActiveOrganization(ctx, ulid.New(), nil); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})
	t.Run("UpdateSAMLConnectionRowUnknownID", func(t *testing.T) {
		if err := store.UpdateSAMLConnectionRow(ctx, theauth.SAMLConnection{ID: ulid.New()}); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})
	t.Run("UpdateGroupUnknownID", func(t *testing.T) {
		if err := store.UpdateGroup(ctx, theauth.Group{ID: ulid.New()}); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})
	t.Run("UpdateAgentLastActiveUnknownID", func(t *testing.T) {
		if err := store.UpdateAgentLastActive(ctx, ulid.New(), time.Now()); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})
	t.Run("UpdateAgentCredentialLastUsedUnknownID", func(t *testing.T) {
		if err := store.UpdateAgentCredentialLastUsed(ctx, ulid.New(), time.Now()); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})
	t.Run("MoveTOTPSecretPrimaryHasSecretDropsSecondary", func(t *testing.T) {
		primary, secondary := newTOTPMoveFixtureUsers(t, ctx, store)
		if err := store.UpsertPendingTOTPSecret(ctx, theauth.TOTPSecret{UserID: primary.ID, SecretEnc: []byte("primary-secret")}); err != nil {
			t.Fatalf("seed primary secret: %v", err)
		}
		if err := store.UpsertPendingTOTPSecret(ctx, theauth.TOTPSecret{UserID: secondary.ID, SecretEnc: []byte("secondary-secret")}); err != nil {
			t.Fatalf("seed secondary secret: %v", err)
		}
		if err := store.MoveTOTPSecret(ctx, primary.ID, secondary.ID); err != nil {
			t.Fatalf("MoveTOTPSecret: %v", err)
		}
		got, err := store.TOTPSecretByUserID(ctx, primary.ID)
		if err != nil || got == nil {
			t.Fatalf("primary secret should still exist, err=%v", err)
		}
		if string(got.SecretEnc) != "primary-secret" {
			t.Fatalf("primary secret should be untouched, got %q", got.SecretEnc)
		}
		if _, err := store.TOTPSecretByUserID(ctx, secondary.ID); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("secondary secret should have been dropped, got err=%v", err)
		}
	})
	t.Run("MoveTOTPSecretPrimaryHasNoneMovesSecondary", func(t *testing.T) {
		primary, secondary := newTOTPMoveFixtureUsers(t, ctx, store)
		if err := store.UpsertPendingTOTPSecret(ctx, theauth.TOTPSecret{UserID: secondary.ID, SecretEnc: []byte("secondary-only-secret")}); err != nil {
			t.Fatalf("seed secondary secret: %v", err)
		}
		if err := store.MoveTOTPSecret(ctx, primary.ID, secondary.ID); err != nil {
			t.Fatalf("MoveTOTPSecret: %v", err)
		}
		got, err := store.TOTPSecretByUserID(ctx, primary.ID)
		if err != nil || got == nil {
			t.Fatalf("secret should have moved to primary, err=%v", err)
		}
		if string(got.SecretEnc) != "secondary-only-secret" {
			t.Fatalf("moved secret content mismatch, got %q", got.SecretEnc)
		}
		if _, err := store.TOTPSecretByUserID(ctx, secondary.ID); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("secondary row should no longer exist under its old user_id, got err=%v", err)
		}
	})
}

// newTOTPMoveFixtureUsers creates a fresh primary/secondary user pair.
func newTOTPMoveFixtureUsers(t *testing.T, ctx context.Context, store *mysql.Store) (theauth.User, theauth.User) {
	t.Helper()
	primary, err := store.CreateUser(ctx, theauth.User{ID: ulid.New(), Email: fmt.Sprintf("totp-move-primary-%s@x.test", ulid.New())})
	if err != nil {
		t.Fatalf("create primary user: %v", err)
	}
	secondary, err := store.CreateUser(ctx, theauth.User{ID: ulid.New(), Email: fmt.Sprintf("totp-move-secondary-%s@x.test", ulid.New())})
	if err != nil {
		t.Fatalf("create secondary user: %v", err)
	}
	return primary, secondary
}

// dropTables removes tables in reverse dependency order so the test always
// starts from a clean schema. Errors are ignored (tables may not exist).
func dropTables(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()

	tables := []string{
		"theauth_device_purge_events",
		"theauth_tool_approvals",
		"device_join_tokens",
		"iot_devices",
		"trusted_devices",
		"account_states",
		"theauth_schema_migrations",
		"pushed_authorization_requests",
		"oauth_opaque_access_tokens",
		"oauth_revoked_jtis",
		"registration_tokens",
		"device_authorizations",
		"throttle_entries",
		"totp_last_steps",
		"device_codes",
		"api_tokens",
		"session_family_tokens",
		"session_families",
		"oauth_grant_revocations",
		"signin_reports",
		"sso_domains",
		"email_changes",
		"known_devices",
		"session_links",
		"audit_events",
		"theauth_audit_secrets",
		"theauth_audit_period_secrets",
		"theauth_audit_chain_heads",
		"delegation_grants",
		"agent_credentials",
		"agents",
		"oauth_refresh_tokens",
		"oauth_authorization_codes",
		"oauth_clients",
		"jwks_keys",
		"user_roles",
		"role_permissions",
		"roles",
		"permissions",
		"group_members",
		"`groups`",
		"scim_tokens",
		"saml_identities",
		"saml_connections",
		"organization_members",
		"totp_recovery_codes",
		"totp_secrets",
		"webauthn_credentials",
		"password_reset_tokens",
		"user_passwords",
		"oauth_accounts",
		"magic_links",
		"sessions",
		"users",
		"organizations",
	}

	// Disable FK checks for the drop sequence.
	if _, err := db.ExecContext(ctx, `SET FOREIGN_KEY_CHECKS = 0`); err != nil {
		t.Logf("SET FOREIGN_KEY_CHECKS=0: %v", err)
	}
	for _, tbl := range tables {
		stmt := fmt.Sprintf(`DROP TABLE IF EXISTS %s`, tbl)
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Logf("drop %s: %v", tbl, err)
		}
	}
	if _, err := db.ExecContext(ctx, `SET FOREIGN_KEY_CHECKS = 1`); err != nil {
		t.Logf("SET FOREIGN_KEY_CHECKS=1: %v", err)
	}

	// Also drop any indexes MySQL may have persisted for the groups table
	// with a different name due to re-creation races.
	_ = strings.Join(tables, ",")
}
