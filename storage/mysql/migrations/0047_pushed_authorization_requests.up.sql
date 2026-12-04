-- 0047: RFC 9126 pushed authorization requests, one row per request_uri. VARBINARY keeps the
-- handle byte exact and lets any input be compared without a charset error.
CREATE TABLE IF NOT EXISTS pushed_authorization_requests (
    request_uri VARBINARY(255) PRIMARY KEY,
    payload     MEDIUMBLOB NOT NULL,
    expires_at  DATETIME(6) NOT NULL,
    consumed_at DATETIME(6),
    KEY idx_par_expires_at (expires_at)
);
