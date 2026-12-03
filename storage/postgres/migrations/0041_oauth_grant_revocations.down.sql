-- Rolling the code back does not need this: the table is only read when Config.ConnectedApps is
-- set. Dropping it lets evidence older than a revocation be accepted again until it expires.
DROP INDEX IF EXISTS idx_oauth_opaque_access_tokens_jti;
DROP INDEX IF EXISTS idx_oauth_authorization_codes_user_client;
DROP INDEX IF EXISTS idx_oauth_refresh_tokens_user_client;
DROP TABLE IF EXISTS oauth_grant_revocations;
