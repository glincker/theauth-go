-- 0045: SSO domain claims on SAML connections. The generated column gives the unique index one
-- verified holder per domain. The token is published in DNS, so it is stored as is.
CREATE TABLE IF NOT EXISTS sso_domains (
    id              BINARY(16) PRIMARY KEY,
    connection_id   BINARY(16) NOT NULL,
    domain          VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token           VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at      DATETIME(6) NOT NULL,
    verified_at     DATETIME(6),
    last_checked_at DATETIME(6),
    failed_checks   INT NOT NULL DEFAULT 0,
    verified_domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin
        GENERATED ALWAYS AS (IF(verified_at IS NULL, NULL, domain)) STORED,
    UNIQUE KEY uq_sso_domains_connection_domain (connection_id, domain),
    UNIQUE KEY uq_sso_domains_verified (verified_domain),
    KEY idx_sso_domains_domain (domain),
    KEY idx_sso_domains_due (last_checked_at),
    CONSTRAINT fk_sso_domains_connection FOREIGN KEY (connection_id) REFERENCES saml_connections(id) ON DELETE CASCADE
);
