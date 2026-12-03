-- 0050: Client ID Metadata Document clients have no oauth_clients row, so codes, refresh tokens
-- and backchannel requests can no longer require one. A trigger keeps the cascade for stored clients.
ALTER TABLE oauth_authorization_codes DROP CONSTRAINT IF EXISTS oauth_authorization_codes_client_id_fkey;
ALTER TABLE oauth_refresh_tokens DROP CONSTRAINT IF EXISTS oauth_refresh_tokens_client_id_fkey;
ALTER TABLE backchannel_requests DROP CONSTRAINT IF EXISTS backchannel_requests_client_id_fkey;

CREATE INDEX IF NOT EXISTS idx_oauth_authorization_codes_client ON oauth_authorization_codes(client_id);
CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_client ON oauth_refresh_tokens(client_id);

CREATE OR REPLACE FUNCTION theauth_oauth_client_cascade() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM oauth_authorization_codes WHERE client_id = OLD.client_id;
    DELETE FROM oauth_refresh_tokens WHERE client_id = OLD.client_id;
    DELETE FROM backchannel_requests WHERE client_id = OLD.client_id;
    RETURN OLD;
END
$$;

DROP TRIGGER IF EXISTS theauth_oauth_clients_cascade ON oauth_clients;
CREATE TRIGGER theauth_oauth_clients_cascade AFTER DELETE ON oauth_clients
    FOR EACH ROW EXECUTE FUNCTION theauth_oauth_client_cascade();
