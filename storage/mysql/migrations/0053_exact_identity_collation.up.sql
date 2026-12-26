-- 0053: identifiers that decide who signs in compare byte for byte, not ignoring case or accents.
-- A binary collation is strictly finer than the old one, so no existing unique index can collide.
-- utf8mb4_0900_bin is used over utf8mb4_bin because it does not pad trailing spaces either.
-- Needs MySQL 8.0.17 or later. On large tables, and before upgrading in any case, read the 0053
-- notes in docs/STORAGE.md (duplicate pre-check and online schema changes).
-- Every release wrote emails lowercased, so this only touches rows written by hand.
UPDATE users SET email = LOWER(email) WHERE BINARY email <> BINARY LOWER(email);
ALTER TABLE users MODIFY email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
ALTER TABLE magic_links MODIFY email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
ALTER TABLE email_changes
    MODIFY old_email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    MODIFY new_email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
ALTER TABLE oauth_accounts MODIFY provider_user_id VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
ALTER TABLE iot_devices MODIFY spiffe_id VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL;
