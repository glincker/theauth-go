-- 0043: self serve email change. Pending confirm links and undo links, token hashes only.
CREATE TABLE email_changes (
    token_hash bytea PRIMARY KEY,
    id         uuid NOT NULL,
    user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind       text NOT NULL,
    old_email  citext NOT NULL,
    new_email  citext NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    old_email_verified_at timestamptz,
    session_id uuid NOT NULL,
    requested_at timestamptz
);

CREATE UNIQUE INDEX uq_email_changes_pending ON email_changes (user_id) WHERE kind = 'confirm';
CREATE INDEX idx_email_changes_user_id ON email_changes (user_id);
CREATE INDEX idx_email_changes_old_email ON email_changes (old_email);
CREATE INDEX idx_email_changes_expires ON email_changes (expires_at);
