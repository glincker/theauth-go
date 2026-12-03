-- 0032: remembered device sign-ins (persistent sessions). Only verifier hashes are stored.
CREATE TABLE IF NOT EXISTS session_families (
    id                   BINARY(16) PRIMARY KEY,
    user_id              BINARY(16) NOT NULL,
    session_id           BINARY(16) NOT NULL,
    previous_session_id  BINARY(16) NULL,
    generation           BIGINT NOT NULL,
    parent_generation    BIGINT NOT NULL,
    rerotated_from       BIGINT NOT NULL,
    verifier_hash        VARBINARY(255) NOT NULL,
    method               VARCHAR(64) NOT NULL DEFAULT '',
    auth_methods         JSON NULL,
    auth_time            DATETIME(6) NOT NULL,
    user_agent           TEXT NOT NULL DEFAULT (''),
    ip                   VARCHAR(45) NOT NULL DEFAULT '',
    label                TEXT NOT NULL DEFAULT (''),
    created_at           DATETIME(6) NOT NULL,
    rotated_at           DATETIME(6) NOT NULL,
    last_used_at         DATETIME(6) NOT NULL,
    used_at              DATETIME(6),
    idle_timeout_seconds BIGINT NOT NULL,
    expires_at           DATETIME(6) NOT NULL,
    forgotten_at         DATETIME(6),
    revoked_at           DATETIME(6),
    revoke_reason        VARCHAR(255) NOT NULL DEFAULT '',
    KEY idx_session_families_user_id (user_id),
    KEY idx_session_families_session_id (session_id),
    KEY idx_session_families_previous_session (previous_session_id),
    CONSTRAINT fk_session_families_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS session_family_tokens (
    family_id     BINARY(16) NOT NULL,
    verifier_hash VARBINARY(255) NOT NULL,
    generation    BIGINT NOT NULL,
    created_at    DATETIME(6) NOT NULL,
    PRIMARY KEY (family_id, verifier_hash),
    CONSTRAINT fk_session_family_tokens_family FOREIGN KEY (family_id) REFERENCES session_families(id) ON DELETE CASCADE
);
