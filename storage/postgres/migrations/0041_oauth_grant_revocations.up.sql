-- 0041: connected apps. One revocation watermark per (user, client), plus the indexes revoking by
-- user and client uses. No foreign keys: a watermark must outlive a deleted user or client, and
-- CIMD clients have no oauth_clients row.
CREATE TABLE IF NOT EXISTS oauth_grant_revocations (
    user_id    uuid NOT NULL,
    client_id  text NOT NULL,
    revoked_at timestamptz NOT NULL,
    completed_at timestamptz,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (user_id, client_id)
);

CREATE INDEX IF NOT EXISTS idx_oauth_grant_revocations_expires ON oauth_grant_revocations(expires_at);
CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_user_client ON oauth_refresh_tokens(user_id, client_id);
CREATE INDEX IF NOT EXISTS idx_oauth_authorization_codes_user_client ON oauth_authorization_codes(user_id, client_id);
CREATE INDEX IF NOT EXISTS idx_oauth_opaque_access_tokens_jti ON oauth_opaque_access_tokens(jti);
