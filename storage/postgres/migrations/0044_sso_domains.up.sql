-- 0044: SSO domain claims on SAML connections. One verified holder per domain. The token is
-- published in DNS, so it is stored as is.
CREATE TABLE sso_domains (
    id              uuid PRIMARY KEY,
    connection_id   uuid NOT NULL REFERENCES saml_connections(id) ON DELETE CASCADE,
    domain          text NOT NULL,
    token           text NOT NULL,
    created_at      timestamptz NOT NULL,
    verified_at     timestamptz,
    last_checked_at timestamptz,
    failed_checks   integer NOT NULL DEFAULT 0,
    CONSTRAINT uq_sso_domains_connection_domain UNIQUE (connection_id, domain)
);

CREATE UNIQUE INDEX uq_sso_domains_verified ON sso_domains (domain) WHERE verified_at IS NOT NULL;
CREATE INDEX idx_sso_domains_domain ON sso_domains (domain);
CREATE INDEX idx_sso_domains_due ON sso_domains (last_checked_at) WHERE verified_at IS NOT NULL;
