# SecureBank v1.1 security review (academic demo)

## Baseline findings

The initial repository already used SQLite prepared statements for the query functions (`one`, `all`, `run`), AES-256-GCM for selected records, salted scrypt passwords, role restrictions, transactional transfers, one-time OTP challenges and SQL audit triggers. There were no discovered user-controlled SQL string concatenations in the reviewed server file.

## Changes in v1.1

- Added checks to reject cross-origin cookie-authenticated POSTs even if the `Origin` header is absent (using `Sec-Fetch-Site` or exact same-origin `Referer` as fallback). Unauthenticated non-browser scripts are still allowed to POST JSON without a cookie and without browser metadata.
- Request bodies are bounded by **byte length**, not JavaScript string length.
- Transfer note types and length are validated; objects and arrays are rejected rather than being silently stringified.
- Account-count check is inside `BEGIN IMMEDIATE`, avoiding a time-of-check/time-of-use race.
- Recipient balance safe-integer overflow guard and HMAC audit sequence gap detection were added.
- Added permission policy header and `test/security.test.mjs` regression tests.
- Maintained backward-compatible schema, existing API shape, frontend and demo identities.

## Threat/control matrix

| Threat | Control | Caveat |
| --- | --- | --- |
| SQL injection | `db.prepare(sql).get/run/all(...bindings)` and SQL constraints | Unsafe queries introduced later must still be reviewed |
| Cross-site cookie POST (CSRF) | `SameSite=Strict`; origin / fetch metadata / referer validation | Not a general authentication mechanism or proxy deployment policy |
| Oversized inbound JSON | 16KiB byte cap and JSON content-type checks | Memory/process exhaustion still requires infrastructure safeguards |
| Unauthorized account access | Per-route roles + owner filtering | Review future routes separately |
| Double debit | `BEGIN IMMEDIATE`, unique idempotency key, insufficient-funds check | Real interbank transfers require ledgers and reconciliation |
| Sensitive data extraction | Field AES-GCM and scoped responses, hashed passwords | Emails/balances and other fields remain plaintext; host-level compromise is not prevented |
| Audit modification | SQL no-update/no-delete triggers and linked HMAC chain | Admin/root can remove triggers or truncate the last records; external anchoring absent |
| XSS / data leakage to frontend | HTML escaping, CSP, `Cache-Control:no-store` | Browser security needs continuing review |
| Password spraying | Limited in-memory counters | Shared distributed store needed for multi-instance apps |

## Layer count

Five *logical* layers: (1) HTTP perimeter; (2) auth/roles; (3) transaction rules; (4) DB cryptography and constraints; (5) audit chain. These are overlapping safeguards, not five network appliances.

## Test commands

```shell
node -v
npm test
npm start
```

Demo only. Do not use on an open network or with real customer data.
