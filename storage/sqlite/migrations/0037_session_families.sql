-- 0037: remembered device sign-ins (persistent sessions). Times are unix microseconds.
-- Downgrade: only read when Config.PersistentSessions is set, so older code leaves these
-- tables unused and harmless. Dropping them signs every remembered device out.
CREATE TABLE IF NOT EXISTS theauth_session_families (
    id                   TEXT PRIMARY KEY,
    user_id              TEXT NOT NULL REFERENCES theauth_users (id) ON DELETE CASCADE,
    session_id           TEXT NOT NULL,
    previous_session_id  TEXT,
    generation           BIGINT NOT NULL,
    parent_generation    BIGINT NOT NULL,
    rerotated_from       BIGINT NOT NULL,
    verifier_hash        BLOB NOT NULL,
    method               TEXT NOT NULL DEFAULT '',
    auth_methods         TEXT,
    auth_time            INTEGER NOT NULL,
    user_agent           TEXT NOT NULL DEFAULT '',
    ip                   TEXT NOT NULL DEFAULT '',
    label                TEXT NOT NULL DEFAULT '',
    created_at           INTEGER NOT NULL,
    rotated_at           INTEGER NOT NULL,
    last_used_at         INTEGER NOT NULL,
    used_at              INTEGER,
    idle_timeout_seconds BIGINT NOT NULL,
    expires_at           INTEGER NOT NULL,
    forgotten_at         INTEGER,
    revoked_at           INTEGER,
    revoke_reason        TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS theauth_session_families_user_id_idx ON theauth_session_families (user_id);
CREATE INDEX IF NOT EXISTS theauth_session_families_session_id_idx ON theauth_session_families (session_id);
CREATE INDEX IF NOT EXISTS theauth_session_families_previous_session_idx ON theauth_session_families (previous_session_id);
CREATE INDEX IF NOT EXISTS theauth_session_families_expires_idx ON theauth_session_families (expires_at);

CREATE TABLE IF NOT EXISTS theauth_session_family_tokens (
    family_id     TEXT NOT NULL REFERENCES theauth_session_families (id) ON DELETE CASCADE,
    verifier_hash BLOB NOT NULL,
    generation    BIGINT NOT NULL,
    created_at    INTEGER NOT NULL,
    PRIMARY KEY (family_id, verifier_hash)
);
