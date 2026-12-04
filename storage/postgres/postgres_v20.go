package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// v2.0 Postgres adapter for the OAuth 2.1 authorization server tables (migrations 0011-0014).
// Queries are hand rolled on pgx/v5; sqlc regeneration for these tables is deferred.

func (s *Store) InsertOAuthClient(ctx context.Context, c theauth.OAuthClient) (theauth.OAuthClient, error) {
	const q = `
INSERT INTO oauth_clients (
  id, client_id, client_secret_hash, client_name, redirect_uris,
  grant_types, response_types, scope, token_endpoint_auth_method,
  application_type, contacts, logo_uri, policy_uri, tos_uri,
  jwks_uri, jwks, software_id, software_version, owner_kind,
  owner_user_id, owner_organization_id, owner_agent_id,
  anonymous_registered, registration_access_hash, created_at, updated_at,
  access_token_format, access_token_signed_response_alg, authorization_details_types,
  oidc_metadata
) VALUES (
  $1, $2, $3, $4, $5,
  $6, $7, $8, $9,
  $10, $11, $12, $13, $14,
  $15, $16, $17, $18, $19,
  $20, $21, $22,
  $23, $24, $25, $26,
  $27, $28, $29,
  $30
)
RETURNING client_id, created_at, updated_at`
	ownerKind := clientOwnerKindFor(c)
	now := c.CreatedAt
	if now.IsZero() {
		now = time.Now()
	}
	updated := c.UpdatedAt
	if updated.IsZero() {
		updated = now
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return theauth.OAuthClient{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	row := tx.QueryRow(ctx, q,
		ulidToPgUUID(c.ID),
		c.ClientID,
		nullableBytes(c.ClientSecretHash),
		c.ClientName,
		emptyIfNilStrings(c.RedirectURIs),
		emptyIfNilStrings(c.GrantTypes),
		emptyIfNilStrings(c.ResponseTypes),
		c.Scope,
		nilToDefault(c.TokenEndpointAuthMethod, theauth.ClientAuthSecretBasic),
		nilToDefault(c.ApplicationType, "web"),
		emptyIfNilStrings(c.Contacts),
		c.LogoURI,
		c.PolicyURI,
		c.TosURI,
		c.JwksURI,
		nullableBytes(c.Jwks),
		c.SoftwareID,
		c.SoftwareVersion,
		ownerKind,
		ulidPtrToPgUUID(c.Owner.UserID),
		ulidPtrToPgUUID(c.Owner.OrganizationID),
		ulidPtrToPgUUID(c.Owner.AgentID),
		c.AnonymousRegistered,
		nullableBytes(c.RegistrationAccessHash),
		timeToTs(now),
		timeToTs(updated),
		c.AccessTokenFormat,
		c.AccessTokenSignedResponseAlg,
		emptyIfNilStrings(c.AuthorizationDetailsTypes),
		string(c.OIDCMetadataJSON()),
	)
	var clientID string
	var createdAt, updatedAt pgtype.Timestamptz
	if err := row.Scan(&clientID, &createdAt, &updatedAt); err != nil {
		return theauth.OAuthClient{}, err
	}
	// An insert racing an earlier delete of this client id may have left grants, which must not
	// become live again.
	for _, del := range []string{
		`DELETE FROM oauth_authorization_codes WHERE client_id = $1`,
		`DELETE FROM oauth_refresh_tokens WHERE client_id = $1`,
	} {
		if _, err := tx.Exec(ctx, del, c.ClientID); err != nil {
			return theauth.OAuthClient{}, fmt.Errorf("delete leftover grants: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return theauth.OAuthClient{}, err
	}
	c.ClientID = clientID
	c.CreatedAt = tsToTime(createdAt)
	c.UpdatedAt = tsToTime(updatedAt)
	return c, nil
}

func (s *Store) OAuthClientByClientID(ctx context.Context, clientID string) (*theauth.OAuthClient, error) {
	const q = `
SELECT id, client_id, client_secret_hash, client_name, redirect_uris,
       grant_types, response_types, scope, token_endpoint_auth_method,
       application_type, contacts, logo_uri, policy_uri, tos_uri,
       jwks_uri, jwks, software_id, software_version, owner_kind,
       owner_user_id, owner_organization_id, owner_agent_id,
       anonymous_registered, registration_access_hash, created_at, updated_at,
       access_token_format, access_token_signed_response_alg, authorization_details_types,
       oidc_metadata
FROM oauth_clients WHERE client_id = $1`
	c, err := scanOAuthClient(s.pool.QueryRow(ctx, q, clientID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, err
	}
	return &c, nil
}

func (s *Store) UpdateOAuthClient(ctx context.Context, c theauth.OAuthClient) (theauth.OAuthClient, error) {
	const q = `
UPDATE oauth_clients SET
  client_name = $2, redirect_uris = $3, grant_types = $4, response_types = $5,
  scope = $6, token_endpoint_auth_method = $7, application_type = $8,
  contacts = $9, logo_uri = $10, policy_uri = $11, tos_uri = $12,
  jwks_uri = $13, jwks = $14, software_id = $15, software_version = $16,
  access_token_format = $17, access_token_signed_response_alg = $18,
  authorization_details_types = $19, oidc_metadata = $20,
  updated_at = now()
WHERE client_id = $1
RETURNING updated_at`
	row := s.pool.QueryRow(ctx, q,
		c.ClientID,
		c.ClientName,
		emptyIfNilStrings(c.RedirectURIs),
		emptyIfNilStrings(c.GrantTypes),
		emptyIfNilStrings(c.ResponseTypes),
		c.Scope,
		c.TokenEndpointAuthMethod,
		c.ApplicationType,
		emptyIfNilStrings(c.Contacts),
		c.LogoURI,
		c.PolicyURI,
		c.TosURI,
		c.JwksURI,
		nullableBytes(c.Jwks),
		c.SoftwareID,
		c.SoftwareVersion,
		c.AccessTokenFormat,
		c.AccessTokenSignedResponseAlg,
		emptyIfNilStrings(c.AuthorizationDetailsTypes),
		string(c.OIDCMetadataJSON()),
	)
	var updatedAt pgtype.Timestamptz
	if err := row.Scan(&updatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return theauth.OAuthClient{}, storage.ErrNotFound
		}
		return theauth.OAuthClient{}, err
	}
	c.UpdatedAt = tsToTime(updatedAt)
	return c, nil
}

func (s *Store) DeleteOAuthClient(ctx context.Context, clientID string) error {
	const q = `DELETE FROM oauth_clients WHERE client_id = $1`
	tag, err := s.pool.Exec(ctx, q, clientID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func (s *Store) InsertAuthorizationCode(ctx context.Context, c theauth.AuthorizationCode) error {
	const q = `
INSERT INTO oauth_authorization_codes (
  code, client_id, user_id, organization_id, redirect_uri, scope, resource,
  code_challenge, code_challenge_method, nonce, expires_at, created_at,
  authorization_details, auth_time, acr, amr
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`
	created := c.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	_, err := s.pool.Exec(ctx, q,
		c.Code,
		c.ClientID,
		ulidToPgUUID(c.UserID),
		ulidPtrToPgUUID(c.OrganizationID),
		c.RedirectURI,
		c.Scope,
		c.Resource,
		c.CodeChallenge,
		c.CodeChallengeMethod,
		c.Nonce,
		timeToTs(c.ExpiresAt),
		timeToTs(created),
		nullableBytes(c.AuthorizationDetails),
		authTimeToTs(c.AuthTime),
		c.ACR,
		strings.Join(c.AMR, " "),
	)
	return err
}

// ConsumeAuthorizationCode uses DELETE ... RETURNING for atomicity: exactly
// one of N concurrent callers wins per code.
func (s *Store) ConsumeAuthorizationCode(ctx context.Context, code string) (*theauth.AuthorizationCode, error) {
	const q = `
DELETE FROM oauth_authorization_codes
WHERE code = $1
RETURNING code, client_id, user_id, organization_id, redirect_uri, scope, resource,
          code_challenge, code_challenge_method, nonce, expires_at, created_at,
          authorization_details, auth_time, acr, amr`
	row := s.pool.QueryRow(ctx, q, code)
	var (
		out     theauth.AuthorizationCode
		userID  pgtype.UUID
		orgID   pgtype.UUID
		expires pgtype.Timestamptz
		created pgtype.Timestamptz
		scope   []string
		nonce   string
		method  string
		details []byte
		authAt  pgtype.Timestamptz
		amr     string
	)
	err := row.Scan(
		&out.Code,
		&out.ClientID,
		&userID,
		&orgID,
		&out.RedirectURI,
		&scope,
		&out.Resource,
		&out.CodeChallenge,
		&method,
		&nonce,
		&expires,
		&created,
		&details,
		&authAt,
		&out.ACR,
		&amr,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, err
	}
	out.AuthorizationDetails = details
	out.AuthTime = authTimeFromTs(authAt)
	out.AMR = strings.Fields(amr)
	out.UserID = pgUUIDToULID(userID)
	out.OrganizationID = pgUUIDToULIDPtr(orgID)
	out.Scope = scope
	out.Nonce = nonce
	out.CodeChallengeMethod = method
	out.ExpiresAt = tsToTime(expires)
	out.CreatedAt = tsToTime(created)
	return &out, nil
}

func (s *Store) InsertRefreshToken(ctx context.Context, t theauth.RefreshToken) error {
	const q = `
INSERT INTO oauth_refresh_tokens (
  id, hash, family_id, client_id, user_id, agent_id, scope, resource,
  parent_jti, issued_at, expires_at, dpop_jkt, auth_code_hash, authorization_details,
  auth_time, acr, amr
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`
	_, err := s.pool.Exec(ctx, q,
		ulidToPgUUID(t.ID),
		t.Hash,
		ulidToPgUUID(t.FamilyID),
		t.ClientID,
		ulidPtrToPgUUID(t.UserID),
		ulidPtrToPgUUID(t.AgentID),
		t.Scope,
		t.Resource,
		t.ParentJTI,
		timeToTs(t.IssuedAt),
		timeToTs(t.ExpiresAt),
		t.DPoPJKT,
		t.AuthCodeHash,
		nullableBytes(t.AuthorizationDetails),
		authTimeToTs(t.AuthTime),
		t.ACR,
		strings.Join(t.AMR, " "),
	)
	return err
}

func (s *Store) RefreshTokenByHash(ctx context.Context, hash []byte) (*theauth.RefreshToken, error) {
	const q = `
SELECT id, hash, family_id, client_id, user_id, agent_id, scope, resource,
       parent_jti, issued_at, expires_at, revoked_at, revocation_note,
       dpop_jkt, auth_code_hash, authorization_details, auth_time, acr, amr
FROM oauth_refresh_tokens WHERE hash = $1`
	row := s.pool.QueryRow(ctx, q, hash)
	var (
		id, familyID              pgtype.UUID
		userID, agentID           pgtype.UUID
		issued, expires           pgtype.Timestamptz
		revoked                   pgtype.Timestamptz
		parentJTI, resource, note string
		dpopJKT, authCodeHash     string
		hashOut, details          []byte
		scope                     []string
		clientID                  string
		authAt                    pgtype.Timestamptz
		acr, amr                  string
	)
	err := row.Scan(&id, &hashOut, &familyID, &clientID, &userID, &agentID,
		&scope, &resource, &parentJTI, &issued, &expires, &revoked, &note,
		&dpopJKT, &authCodeHash, &details, &authAt, &acr, &amr)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, err
	}
	out := theauth.RefreshToken{
		ID:             pgUUIDToULID(id),
		Hash:           hashOut,
		FamilyID:       pgUUIDToULID(familyID),
		ClientID:       clientID,
		UserID:         pgUUIDToULIDPtr(userID),
		AgentID:        pgUUIDToULIDPtr(agentID),
		Scope:          scope,
		Resource:       resource,
		ParentJTI:      parentJTI,
		IssuedAt:       tsToTime(issued),
		ExpiresAt:      tsToTime(expires),
		RevokedAt:      tsToTimePtr(revoked),
		RevocationNote: note,
		DPoPJKT:        dpopJKT,
		AuthCodeHash:   authCodeHash,

		AuthorizationDetails: details,
		AuthTime:             authTimeFromTs(authAt),
		ACR:                  acr,
		AMR:                  strings.Fields(amr),
	}
	return &out, nil
}

func (s *Store) RevokeRefreshToken(ctx context.Context, hash []byte, reason string) error {
	const q = `UPDATE oauth_refresh_tokens SET revoked_at = now(), revocation_note = $2 WHERE hash = $1 AND revoked_at IS NULL`
	tag, err := s.pool.Exec(ctx, q, hash, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// RevokeRefreshTokensByAuthCode revokes the rotation families of the code under codeHash and
// returns the revoked access-token jtis.
func (s *Store) RevokeRefreshTokensByAuthCode(ctx context.Context, codeHash, reason string) ([]string, error) {
	if codeHash == "" {
		return nil, nil
	}
	const q = `
UPDATE oauth_refresh_tokens SET revoked_at = now(), revocation_note = $2
WHERE revoked_at IS NULL AND family_id IN (
    SELECT family_id FROM oauth_refresh_tokens WHERE auth_code_hash = $1
)
RETURNING parent_jti`
	rows, err := s.pool.Query(ctx, q, codeHash, reason)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jtis []string
	for rows.Next() {
		var j string
		if err := rows.Scan(&j); err != nil {
			return nil, err
		}
		jtis = append(jtis, j)
	}
	return jtis, rows.Err()
}

// DenyAccessToken records jti as revoked until expiresAt (opt-in access
// token revocation).
func (s *Store) DenyAccessToken(ctx context.Context, jti string, expiresAt time.Time) error {
	if _, err := s.pool.Exec(ctx, `
INSERT INTO oauth_revoked_jtis (jti, expires_at) VALUES ($1, $2)
ON CONFLICT (jti) DO UPDATE SET expires_at = EXCLUDED.expires_at`, jti, timeToTs(expiresAt)); err != nil {
		return err
	}
	// Opportunistic purge keeps the table bounded by live revocations.
	_, _ = s.pool.Exec(ctx, `DELETE FROM oauth_revoked_jtis WHERE expires_at < now()`)
	return nil
}

// IsAccessTokenDenied reports whether jti is on the unexpired denylist.
func (s *Store) IsAccessTokenDenied(ctx context.Context, jti string) (bool, error) {
	var denied bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM oauth_revoked_jtis WHERE jti = $1 AND expires_at > now())`, jti).Scan(&denied)
	return denied, err
}

func (s *Store) RevokeRefreshTokenFamily(ctx context.Context, familyID theauth.ULID, reason string) error {
	const q = `UPDATE oauth_refresh_tokens SET revoked_at = now(), revocation_note = $2 WHERE family_id = $1 AND revoked_at IS NULL`
	_, err := s.pool.Exec(ctx, q, ulidToPgUUID(familyID), reason)
	return err
}

func (s *Store) InsertJWKSKey(ctx context.Context, k theauth.JWKSKey) error {
	const q = `
INSERT INTO jwks_keys (kid, alg, use_, public_jwk, private_enc, state, created_at, promoted_at, retired_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
	created := k.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	_, err := s.pool.Exec(ctx, q,
		k.KID,
		k.Alg,
		nilToDefault(k.Use, "sig"),
		nonNilBytes(k.PublicJWK),
		nonNilBytes(k.PrivateEnc),
		k.State,
		timeToTs(created),
		timePtrToTs(k.PromotedAt),
		timePtrToTs(k.RetiredAt),
	)
	return err
}

func (s *Store) JWKSKeyByKID(ctx context.Context, kid string) (*theauth.JWKSKey, error) {
	const q = `SELECT kid, alg, use_, public_jwk, private_enc, state, created_at, promoted_at, retired_at
FROM jwks_keys WHERE kid = $1`
	row := s.pool.QueryRow(ctx, q, kid)
	k, err := scanJWKSKey(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, err
	}
	return &k, nil
}

func (s *Store) JWKSKeysAll(ctx context.Context) ([]theauth.JWKSKey, error) {
	const q = `SELECT kid, alg, use_, public_jwk, private_enc, state, created_at, promoted_at, retired_at
FROM jwks_keys ORDER BY created_at ASC`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []theauth.JWKSKey
	for rows.Next() {
		k, err := scanJWKSKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) UpdateJWKSKeyState(ctx context.Context, kid, state string, at time.Time) error {
	var (
		tag pgconn.CommandTag
		err error
	)
	switch state {
	case theauth.JWKSStateCurrent:
		tag, err = s.pool.Exec(ctx, `UPDATE jwks_keys SET state = $2, promoted_at = $3 WHERE kid = $1`, kid, state, timeToTs(at))
	case theauth.JWKSStateRetired:
		tag, err = s.pool.Exec(ctx, `UPDATE jwks_keys SET state = $2, retired_at = $3 WHERE kid = $1`, kid, state, timeToTs(at))
	default:
		tag, err = s.pool.Exec(ctx, `UPDATE jwks_keys SET state = $2 WHERE kid = $1`, kid, state)
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// AtomicRotateJWKS implements as.JWKSAtomicRotator in one serializable transaction, so
// concurrent callers cannot leave two rows with state = current. The theauth_jwks_one_current
// partial unique index (migration 0015) enforces the same invariant in the database.
func (s *Store) AtomicRotateJWKS(ctx context.Context, retireKIDs []string, demoteKID, promoteKID string, freshKey theauth.JWKSKey, now time.Time) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	nowTs := timeToTs(now)

	for _, kid := range retireKIDs {
		_, err := tx.Exec(ctx,
			`UPDATE jwks_keys SET state = 'retired', retired_at = $2 WHERE kid = $1`,
			kid, nowTs)
		if err != nil {
			return err
		}
	}

	_, err = tx.Exec(ctx,
		`UPDATE jwks_keys SET state = 'previous' WHERE kid = $1`,
		demoteKID)
	if err != nil {
		return err
	}

	_, err = tx.Exec(ctx,
		`UPDATE jwks_keys SET state = 'current', promoted_at = $2 WHERE kid = $1`,
		promoteKID, nowTs)
	if err != nil {
		return err
	}

	created := freshKey.CreatedAt
	if created.IsZero() {
		created = now
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO jwks_keys (kid, alg, use_, public_jwk, private_enc, state, created_at, promoted_at, retired_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		freshKey.KID,
		freshKey.Alg,
		nilToDefault(freshKey.Use, "sig"),
		nonNilBytes(freshKey.PublicJWK),
		nonNilBytes(freshKey.PrivateEnc),
		freshKey.State,
		timeToTs(created),
		timePtrToTs(freshKey.PromotedAt),
		timePtrToTs(freshKey.RetiredAt),
	)
	if err != nil {
		return err
	}

	return tx.Commit(ctx)
}

// Scan helpers and small mappers live in postgres_v20_helpers.go to stay under the LOC budget.
