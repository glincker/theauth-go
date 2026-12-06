-- 0052: IdP-initiated SSO is opted into per SAML connection. Existing rows stay off. The step
-- checks first, so a partly applied run can be repeated.
SET @theauth_ddl = IF((SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'saml_connections' AND column_name = 'allow_idp_initiated') > 0,
    'DO 0',
    'ALTER TABLE saml_connections ADD COLUMN allow_idp_initiated BOOLEAN NOT NULL DEFAULT FALSE');
PREPARE theauth_stmt FROM @theauth_ddl;
EXECUTE theauth_stmt;
DEALLOCATE PREPARE theauth_stmt;
