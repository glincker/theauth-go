-- 0042: connected apps. One revocation watermark per (user, client), plus the indexes revoking by
-- user and client uses. client_id is VARBINARY so client ids match byte for byte. No foreign keys:
-- a watermark must outlive a deleted user or client.
CREATE TABLE IF NOT EXISTS oauth_grant_revocations (
    user_id    BINARY(16) NOT NULL,
    client_id  VARBINARY(2048) NOT NULL,
    revoked_at DATETIME(6) NOT NULL,
    completed_at DATETIME(6) NULL,
    expires_at DATETIME(6) NOT NULL,
    PRIMARY KEY (user_id, client_id),
    KEY idx_oauth_grant_revocations_expires (expires_at)
);

-- MySQL has no CREATE INDEX IF NOT EXISTS, so each index is guarded and the file can be repeated.
SET @theauth_ddl = IF((SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE() AND table_name = 'oauth_refresh_tokens' AND index_name = 'idx_oauth_refresh_tokens_user_client') > 0,
    'DO 0',
    'CREATE INDEX idx_oauth_refresh_tokens_user_client ON oauth_refresh_tokens (user_id, client_id(191))');
PREPARE theauth_stmt FROM @theauth_ddl;
EXECUTE theauth_stmt;
DEALLOCATE PREPARE theauth_stmt;

SET @theauth_ddl = IF((SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE() AND table_name = 'oauth_authorization_codes' AND index_name = 'idx_oauth_authorization_codes_user_client') > 0,
    'DO 0',
    'CREATE INDEX idx_oauth_authorization_codes_user_client ON oauth_authorization_codes (user_id, client_id(191))');
PREPARE theauth_stmt FROM @theauth_ddl;
EXECUTE theauth_stmt;
DEALLOCATE PREPARE theauth_stmt;

SET @theauth_ddl = IF((SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE() AND table_name = 'oauth_opaque_access_tokens' AND index_name = 'idx_oauth_opaque_access_tokens_jti') > 0,
    'DO 0',
    'CREATE INDEX idx_oauth_opaque_access_tokens_jti ON oauth_opaque_access_tokens (jti)');
PREPARE theauth_stmt FROM @theauth_ddl;
EXECUTE theauth_stmt;
DEALLOCATE PREPARE theauth_stmt;
