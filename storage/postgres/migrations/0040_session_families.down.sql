-- Rolling the code back does not need this: the tables are only read when
-- Config.PersistentSessions is set. Dropping them signs every remembered device out.
DROP TABLE IF EXISTS session_family_tokens;
DROP TABLE IF EXISTS session_families;
