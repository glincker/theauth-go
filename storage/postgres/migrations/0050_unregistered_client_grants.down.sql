-- Reverse of 0050. Grants of clients without a stored row are removed, since the keys refuse them.
DROP TRIGGER IF EXISTS theauth_oauth_clients_cascade ON oauth_clients;
DROP FUNCTION IF EXISTS theauth_oauth_client_cascade();
DROP INDEX IF EXISTS idx_oauth_authorization_codes_client;
DROP INDEX IF EXISTS idx_oauth_refresh_tokens_client;

DELETE FROM oauth_authorization_codes c WHERE NOT EXISTS (SELECT 1 FROM oauth_clients o WHERE o.client_id = c.client_id);
DELETE FROM oauth_refresh_tokens c WHERE NOT EXISTS (SELECT 1 FROM oauth_clients o WHERE o.client_id = c.client_id);
DELETE FROM backchannel_requests c WHERE NOT EXISTS (SELECT 1 FROM oauth_clients o WHERE o.client_id = c.client_id);

ALTER TABLE oauth_authorization_codes ADD CONSTRAINT oauth_authorization_codes_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE;
ALTER TABLE oauth_refresh_tokens ADD CONSTRAINT oauth_refresh_tokens_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE;
ALTER TABLE backchannel_requests ADD CONSTRAINT backchannel_requests_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE;
