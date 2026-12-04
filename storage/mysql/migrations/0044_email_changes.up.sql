-- 0044: self serve email change. Pending confirm links and undo links, token hashes only. One
-- pending change per user is held by locking the user row.
-- Addresses compare like users.email on a default server, whatever the database default is.
CREATE TABLE IF NOT EXISTS email_changes (
    token_hash VARBINARY(64) PRIMARY KEY,
    id         BINARY(16) NOT NULL,
    user_id    BINARY(16) NOT NULL,
    kind       VARCHAR(16) NOT NULL,
    old_email  VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci NOT NULL,
    new_email  VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci NOT NULL,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    used_at    DATETIME(6),
    old_email_verified_at DATETIME(6),
    session_id BINARY(16) NOT NULL,
    requested_at DATETIME(6),
    KEY idx_email_changes_user_id (user_id),
    KEY idx_email_changes_old_email (old_email),
    KEY idx_email_changes_expires (expires_at),
    CONSTRAINT fk_email_changes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
