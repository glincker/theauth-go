# Storage backends

Persistence is split into small capability interfaces, and `New` fails at startup if a feature you enabled has no matching capability. Full matrix: [Capability interfaces](https://docs.theauth.dev/go/concepts/capability-interfaces).

| Capability | memory | sqlite | postgres | mysql |
|---|---|---|---|---|
| Users, sessions, magic links, passwords | Yes | Yes | Yes | Yes |
| OAuth accounts, passkeys, TOTP, audit log | Yes | Yes | Yes | Yes |
| Scoped API tokens, device grant, session management | Yes | Yes | Yes | Yes |
| Organizations, SAML, SCIM, RBAC | Yes | Yes | Yes | Yes |
| OAuth 2.1 authorization server, agent identity | Yes | Yes | Yes | Yes |
| CIBA backchannel auth | Yes | Yes | Yes | No |
| OAuth device grant (RFC 8628) and registration tokens | Yes | Yes | Yes | Yes |
| Durable JWT-bearer `jti` replay | Yes | Yes | No | No |

Postgres and MySQL implement the newer token, device, session and throttle capabilities and pass the new `storagetest` suites against live PostgreSQL 14 and MySQL 8. CI runs the full shared contract on `postgres:16`; to run it yourself set `THEAUTH_PG_CONTRACT=1` and a DSN in `THEAUTH_TEST_PG_DSN`. MySQL passes the full shared contract on MySQL 8.4.11 (checked 2026-10-18) and CI runs it on `mysql:8.4`; other MySQL versions and MariaDB are untested. You can write your own backend and verify it with the public [`storagetest`](../storagetest) suite.

## Upgrading MySQL to migration 0053

Migration `0053_exact_identity_collation` makes email, provider user id and SPIFFE id columns compare byte for byte (`utf8mb4_0900_bin`). It needs MySQL 8.0.17 or later.

It first lowercases any `users.email` that holds upper case letters. The library writes addresses lowercased, so only rows written another way change. Run this before upgrading, and resolve any row it returns, because two addresses that differ only in case would break the unique index:

```sql
SELECT BINARY LOWER(email) AS address, COUNT(*) AS n
FROM users GROUP BY address HAVING n > 1;
```

Each `ALTER TABLE ... MODIFY` changes a column collation, which MySQL does by copying the table and blocking writes while it runs. On large tables, apply the statements in `storage/mysql/migrations/0053_exact_identity_collation.up.sql` with your own online schema change tooling (for example gh-ost or pt-online-schema-change) in a planned window before calling `Migrate`. `Migrate` still runs the file afterwards, so time it on a copy of your data first.
