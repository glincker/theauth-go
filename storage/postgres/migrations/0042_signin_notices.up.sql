-- 0042: sign-in notices. Known devices per user and "this was not me" links, hashes only.
CREATE TABLE IF NOT EXISTS known_devices (
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_hash  bytea NOT NULL,
    created_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    PRIMARY KEY (user_id, device_hash)
);

CREATE INDEX IF NOT EXISTS idx_known_devices_last_seen ON known_devices (last_seen_at);

CREATE TABLE IF NOT EXISTS signin_reports (
    token_hash  bytea PRIMARY KEY,
    id          uuid NOT NULL,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_hash bytea,
    user_agent  text NOT NULL DEFAULT '',
    ip_prefix   text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);

CREATE INDEX IF NOT EXISTS idx_signin_reports_user_id ON signin_reports (user_id);
CREATE INDEX IF NOT EXISTS idx_signin_reports_expires ON signin_reports (expires_at);
