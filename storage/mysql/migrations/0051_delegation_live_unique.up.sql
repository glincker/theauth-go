-- 0051: one live delegation grant per user, agent and resource, enforced by the database.
-- Resources compare byte for byte, like the other stores. Each step can be repeated.
ALTER TABLE delegation_grants MODIFY resource TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
-- Rows the old check let in twice: keep the newest live grant of each tuple, revoke the rest.
UPDATE delegation_grants g
JOIN delegation_grants n ON n.user_id = g.user_id AND n.agent_id = g.agent_id AND n.resource = g.resource
    AND n.revoked_at IS NULL AND (n.created_at > g.created_at OR (n.created_at = g.created_at AND n.id > g.id))
SET g.revoked_at = UTC_TIMESTAMP(6), g.revocation_note = 'duplicate_live_grant'
WHERE g.revoked_at IS NULL;
-- resource is TEXT, so the unique key holds its hash, and only while the grant is live.
SET @theauth_ddl = IF((SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'delegation_grants' AND column_name = 'live_resource_hash') > 0,
    'DO 0',
    'ALTER TABLE delegation_grants ADD COLUMN live_resource_hash VARBINARY(32) GENERATED ALWAYS AS (CASE WHEN revoked_at IS NULL THEN UNHEX(SHA2(resource, 256)) END) VIRTUAL, ADD UNIQUE KEY uq_delegation_grants_live (user_id, agent_id, live_resource_hash)');
PREPARE theauth_stmt FROM @theauth_ddl;
EXECUTE theauth_stmt;
DEALLOCATE PREPARE theauth_stmt;
