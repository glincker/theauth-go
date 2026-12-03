-- 0034: remembered device sign-ins (persistent sessions). Only verifier hashes are stored.
CREATE TABLE IF NOT EXISTS session_families (
    id                   uuid PRIMARY KEY,
    user_id              uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id           uuid NOT NULL,
    previous_session_id  uuid,
    generation           bigint NOT NULL,
    parent_generation    bigint NOT NULL,
    rerotated_from       bigint NOT NULL,
    verifier_hash        bytea NOT NULL,
    method               text NOT NULL DEFAULT '',
    auth_methods         text[],
    auth_time            timestamptz NOT NULL,
    user_agent           text NOT NULL DEFAULT '',
    ip                   text NOT NULL DEFAULT '',
    label                text NOT NULL DEFAULT '',
    created_at           timestamptz NOT NULL,
    rotated_at           timestamptz NOT NULL,
    last_used_at         timestamptz NOT NULL,
    used_at              timestamptz,
    idle_timeout_seconds bigint NOT NULL,
    expires_at           timestamptz NOT NULL,
    forgotten_at         timestamptz,
    revoked_at           timestamptz,
    revoke_reason        text NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_session_families_user_id ON session_families (user_id);
CREATE INDEX IF NOT EXISTS idx_session_families_session_id ON session_families (session_id);
CREATE INDEX IF NOT EXISTS idx_session_families_previous_session ON session_families (previous_session_id);

CREATE TABLE IF NOT EXISTS session_family_tokens (
    family_id     uuid NOT NULL REFERENCES session_families(id) ON DELETE CASCADE,
    verifier_hash bytea NOT NULL,
    generation    bigint NOT NULL,
    created_at    timestamptz NOT NULL,
    PRIMARY KEY (family_id, verifier_hash)
);
