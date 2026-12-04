-- 0043: sign-in notices. Known devices per user and "this was not me" links, hashes only.
CREATE TABLE IF NOT EXISTS known_devices (
    user_id      BINARY(16) NOT NULL,
    device_hash  VARBINARY(64) NOT NULL,
    created_at   DATETIME(6) NOT NULL,
    last_seen_at DATETIME(6) NOT NULL,
    PRIMARY KEY (user_id, device_hash),
    KEY idx_known_devices_last_seen (last_seen_at),
    CONSTRAINT fk_known_devices_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS signin_reports (
    token_hash  VARBINARY(64) PRIMARY KEY,
    id          BINARY(16) NOT NULL,
    user_id     BINARY(16) NOT NULL,
    device_hash VARBINARY(64) NULL,
    user_agent  TEXT NOT NULL DEFAULT (''),
    ip_prefix   VARCHAR(64) NOT NULL DEFAULT '',
    created_at  DATETIME(6) NOT NULL,
    expires_at  DATETIME(6) NOT NULL,
    used_at     DATETIME(6),
    KEY idx_signin_reports_user_id (user_id),
    KEY idx_signin_reports_expires (expires_at),
    CONSTRAINT fk_signin_reports_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
