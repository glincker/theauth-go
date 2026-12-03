-- Rolling the code back does not need this: the tables are only read when Config.SigninNotices is
-- set. Dropping them makes every browser look new again.
DROP TABLE IF EXISTS signin_reports;
DROP TABLE IF EXISTS known_devices;
