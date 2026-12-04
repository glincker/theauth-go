-- 0046: self serve email change. Pending confirm links and undo links, token hashes only.
-- Times are unix microseconds.
-- Downgrade: only read when Config.EmailChange is set, so older code leaves this table unused.
CREATE TABLE IF NOT EXISTS theauth_email_changes (
    token_hash BLOB PRIMARY KEY,
    id         TEXT NOT NULL,
    user_id    TEXT NOT NULL REFERENCES theauth_users (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    old_email  TEXT NOT NULL COLLATE NOCASE,
    new_email  TEXT NOT NULL COLLATE NOCASE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    old_email_verified_at INTEGER,
    session_id TEXT NOT NULL,
    requested_at INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS theauth_email_changes_pending_uq ON theauth_email_changes (user_id) WHERE kind = 'confirm';
CREATE INDEX IF NOT EXISTS theauth_email_changes_user_idx ON theauth_email_changes (user_id);
CREATE INDEX IF NOT EXISTS theauth_email_changes_old_idx ON theauth_email_changes (old_email);
CREATE INDEX IF NOT EXISTS theauth_email_changes_expires_idx ON theauth_email_changes (expires_at);
