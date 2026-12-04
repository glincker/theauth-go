-- 0047: SSO domain claims on SAML connections (needs 0014). One verified holder per domain. The
-- token is published in DNS, so it is stored as is. Times are unix microseconds.
-- Downgrade: only read when Config.SSODomains is set, so older code leaves this table unused.
CREATE TABLE IF NOT EXISTS theauth_sso_domains (
    id              TEXT PRIMARY KEY,
    connection_id   TEXT NOT NULL REFERENCES theauth_saml_connections (id) ON DELETE CASCADE,
    domain          TEXT NOT NULL,
    token           TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    verified_at     INTEGER,
    last_checked_at INTEGER,
    failed_checks   INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS theauth_sso_domains_conn_uq ON theauth_sso_domains (connection_id, domain);
CREATE UNIQUE INDEX IF NOT EXISTS theauth_sso_domains_verified_uq ON theauth_sso_domains (domain) WHERE verified_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS theauth_sso_domains_domain_idx ON theauth_sso_domains (domain);
CREATE INDEX IF NOT EXISTS theauth_sso_domains_due_idx ON theauth_sso_domains (last_checked_at) WHERE verified_at IS NOT NULL;
