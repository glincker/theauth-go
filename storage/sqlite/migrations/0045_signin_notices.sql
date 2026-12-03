-- 0045: sign-in notices. Known devices per user and "this was not me" links, hashes only.
-- Times are unix microseconds.
-- Downgrade: only read when Config.SigninNotices is set, so older code leaves these tables unused.
CREATE TABLE IF NOT EXISTS theauth_known_devices (
    user_id      TEXT NOT NULL REFERENCES theauth_users (id) ON DELETE CASCADE,
    device_hash  BLOB NOT NULL,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, device_hash)
);

CREATE INDEX IF NOT EXISTS theauth_known_devices_seen_idx ON theauth_known_devices (last_seen_at);

CREATE TABLE IF NOT EXISTS theauth_signin_reports (
    token_hash  BLOB PRIMARY KEY,
    id          TEXT NOT NULL,
    user_id     TEXT NOT NULL REFERENCES theauth_users (id) ON DELETE CASCADE,
    device_hash BLOB,
    user_agent  TEXT NOT NULL DEFAULT '',
    ip_prefix   TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER
);

CREATE INDEX IF NOT EXISTS theauth_signin_reports_user_idx ON theauth_signin_reports (user_id);
CREATE INDEX IF NOT EXISTS theauth_signin_reports_expires_idx ON theauth_signin_reports (expires_at);
