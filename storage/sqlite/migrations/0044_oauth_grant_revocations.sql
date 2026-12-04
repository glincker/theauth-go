-- 0044: connected apps. One revocation watermark per (user, client), plus the indexes revoking by
-- user and client uses. No foreign keys: a watermark must outlive a deleted user or client, and
-- CIMD clients have no row. Times are unix microseconds.
-- Downgrade: only read when Config.ConnectedApps is set, so older code leaves it unused.
CREATE TABLE IF NOT EXISTS theauth_oauth_grant_revocations (
    user_id    TEXT NOT NULL,
    client_id  TEXT NOT NULL,
    revoked_at INTEGER NOT NULL,
    completed_at INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id)
);

CREATE INDEX IF NOT EXISTS theauth_oauth_grant_revocations_expires_idx ON theauth_oauth_grant_revocations (expires_at);
CREATE INDEX IF NOT EXISTS theauth_oauth_refresh_tokens_user_client_idx ON theauth_oauth_refresh_tokens (user_id, client_id);
CREATE INDEX IF NOT EXISTS theauth_oauth_authorization_codes_user_client_idx ON theauth_oauth_authorization_codes (user_id, client_id);
CREATE INDEX IF NOT EXISTS theauth_oauth_opaque_access_tokens_jti_idx ON theauth_oauth_opaque_access_tokens (jti);
