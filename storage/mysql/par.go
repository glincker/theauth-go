package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2/storage"
)

// par.go: RFC 9126 pushed authorization requests over migration 0047.

// parPurgeBatch bounds the expired rows one insert removes.
const parPurgeBatch = 100

// InsertPushedRequest stores a pushed authorization request. requestURI is the full urn: string and
// payload the JSON encoded request.
func (s *Store) InsertPushedRequest(ctx context.Context, requestURI string, payload []byte, expiresAt time.Time) error {
	// Opportunistic purge: nothing else removes consumed or abandoned rows.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM pushed_authorization_requests WHERE expires_at <= ? LIMIT ?`,
		timeUTC(time.Now()), parPurgeBatch); err != nil {
		return fmt.Errorf("mysql: insert pushed request: %w", err)
	}
	if payload == nil {
		payload = []byte{}
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO pushed_authorization_requests (request_uri, payload, expires_at) VALUES (?, ?, ?)`,
		[]byte(requestURI), payload, timeUTC(expiresAt)); err != nil {
		return fmt.Errorf("mysql: insert pushed request: %w", err)
	}
	return nil
}

// ConsumePushedRequest marks the row consumed and returns its payload. Unknown, consumed and
// expired handles are all not found. The conditional UPDATE picks the single winner.
func (s *Store) ConsumePushedRequest(ctx context.Context, requestURI string) ([]byte, error) {
	now := timeUTC(time.Now())
	n, err := s.affected(ctx, "consume pushed request", `
UPDATE pushed_authorization_requests SET consumed_at = ?
WHERE request_uri = ? AND consumed_at IS NULL AND expires_at > ?`, now, []byte(requestURI), now)
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, fmt.Errorf("mysql: consume pushed request: %w", storage.ErrNotFound)
	}
	var payload []byte
	err = s.db.QueryRowContext(ctx, `SELECT payload FROM pushed_authorization_requests WHERE request_uri = ?`,
		[]byte(requestURI)).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("mysql: consume pushed request: %w", storage.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("mysql: consume pushed request: %w", err)
	}
	return payload, nil
}
