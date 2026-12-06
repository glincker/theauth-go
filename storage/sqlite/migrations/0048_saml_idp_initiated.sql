-- 0048: IdP-initiated SSO is opted into per SAML connection (needs 0014). Existing rows stay off.
-- Downgrade: older code never reads the column and its inserts take the default.
ALTER TABLE theauth_saml_connections ADD COLUMN allow_idp_initiated INTEGER NOT NULL DEFAULT 0;
