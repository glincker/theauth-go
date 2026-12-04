package sqlite_test

import (
	"context"
	"testing"

	sqlitestore "github.com/glincker/theauth-go/storage/sqlite"
)

// Revoking deletes codes by user and client, so that pair must be indexed.
func TestConnectedAppsCodeIndex(t *testing.T) {
	t.Parallel()
	db := openDB(t)
	if err := sqlitestore.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	var cols int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master m, pragma_index_info(m.name) i
WHERE m.type = 'index' AND m.tbl_name = 'theauth_oauth_authorization_codes' AND i.seqno = 1 AND i.name = 'client_id'`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if cols == 0 {
		t.Fatal("no (user_id, client_id) index on authorization codes")
	}
}
