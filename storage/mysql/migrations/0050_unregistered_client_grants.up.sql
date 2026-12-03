-- 0050: Client ID Metadata Document clients have no oauth_clients row, so codes and refresh tokens
-- can no longer require one (the store deletes them with their client). Client ids are URLs, so the
-- columns widen to 1024. Each step checks first, so a partly applied run can be repeated.
SET @theauth_ddl = IF((SELECT COUNT(*) FROM information_schema.table_constraints
    WHERE constraint_schema = DATABASE() AND table_name = 'oauth_authorization_codes' AND constraint_name = 'fk_oauth_codes_client') = 0,
    'DO 0',
    'ALTER TABLE oauth_authorization_codes DROP FOREIGN KEY fk_oauth_codes_client, DROP INDEX fk_oauth_codes_client, MODIFY client_id VARCHAR(1024) NOT NULL, ADD INDEX idx_oauth_authorization_codes_client (client_id(191))');
PREPARE theauth_stmt FROM @theauth_ddl;
EXECUTE theauth_stmt;
DEALLOCATE PREPARE theauth_stmt;

SET @theauth_ddl = IF((SELECT COUNT(*) FROM information_schema.table_constraints
    WHERE constraint_schema = DATABASE() AND table_name = 'oauth_refresh_tokens' AND constraint_name = 'fk_oauth_refresh_tokens_client') = 0,
    'DO 0',
    'ALTER TABLE oauth_refresh_tokens DROP FOREIGN KEY fk_oauth_refresh_tokens_client, DROP INDEX fk_oauth_refresh_tokens_client, MODIFY client_id VARCHAR(1024) NOT NULL, ADD INDEX idx_oauth_refresh_tokens_client (client_id(191))');
PREPARE theauth_stmt FROM @theauth_ddl;
EXECUTE theauth_stmt;
DEALLOCATE PREPARE theauth_stmt;

ALTER TABLE oauth_opaque_access_tokens MODIFY client_id VARCHAR(1024) NOT NULL;

ALTER TABLE device_authorizations MODIFY client_id VARCHAR(1024) NOT NULL;
