-- 0051: IdP-initiated SSO is opted into per SAML connection. Existing rows stay off.
ALTER TABLE saml_connections ADD COLUMN IF NOT EXISTS allow_idp_initiated BOOLEAN NOT NULL DEFAULT FALSE;
