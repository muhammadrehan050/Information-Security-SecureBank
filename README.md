# SecureBank v1.1 — Secure Banking Account Management System

Academic simulation only: **no real funds or real customer data**.

## Windows / VS Code quick start

1. Install Node.js 22.13+ (Node 24 is also supported).
2. Extract this ZIP and open the folder that contains `package.json` in VS Code.
3. In Terminal run `node -v`, then `npm start`.
4. Open http://localhost:3000 and log in as `ali@securebank.test` / `DemoBank!2026`.
5. Stop with Ctrl+C. Run all tests with `npm test`.

No external libraries, `npm install`, or separate DB installation required. The SQLite database and a random encryption key are created in `.data` at first launch. **Keep `.data/key` safely**: deleting it makes existing encrypted fields unreadable. `.data` is gitignored. To reset a *demo*, stop the server and delete `.data` (this permanently destroys local demo data).

## Demo roles

| User | Password | Role |
| --- | --- | --- |
| ali@securebank.test | DemoBank!2026 | Customer |
| sara@securebank.test | DemoBank!2026 | Customer |
| staff@securebank.test | DemoBank!2026 | Bank staff |
| admin@securebank.test | DemoBank!2026 | Admin |

Accounts: Ali `100000000001` (PKR 150,000); Sara `100000000002` (PKR 75,000). Amounts in storage are **integer paisa**.

## Five logical security layers

1. **Transport/request boundary:** localhost-only listener, 16KiB JSON body limit, JSON-only writes, same-origin/Fetch-Metadata/Referer checks for cookie-bearing mutations, CSP, clickjacking and cache headers, rate limits.
2. **Authentication and authorization:** salted scrypt hashes, random session tokens hashed in SQLite, HttpOnly SameSite cookies, optional one-time OTP (terminal-only demo), role-based and ownership checks.
3. **Banking and business logic:** server-side input validation, max account counts checked inside transaction, idempotent request IDs, integer-money bounds, atomic transfer debit/credit.
4. **Database:** SQLite prepared `?` parameters (`db.prepare().get/.run/.all`), foreign keys, constraints, encrypted fields (AES-256-GCM), HMAC account lookup.
5. **Audit and integrity:** encrypted audit payloads, append-only SQL triggers, chained HMAC digests and contiguous sequence checks.

## Inbound and outbound security

Inbound attacks tested: SQL injection strings, forged cross-site requests, invalid nested JSON input, unauthorized account access, repeated transfer request IDs, insufficient funds and audit tampering. The API binds every user value as a prepared parameter instead of concatenating it into SQL. Client-supplied role fields are ignored on registration.

Outbound protection: endpoint-specific responses, masked bank account identifiers for staff, exclusion of password hashes/session secrets, output encoding in the frontend (`esc()`), CSP and `Cache-Control: no-store`, encryption at rest for specified sensitive fields. Not all database columns are encrypted: emails, balances, IDs and dates remain readable.

## Important limitations

**This is not a production banking system.** Local HTTP has no TLS; proxy deployment would need HTTPS, `COOKIE_SECURE=1` and reviewed host/forwarded-header handling. OTP is logged in a development terminal and is not an independent factor. Rate limits are in memory; a service restart resets them. The local encryption key is on the same host as the SQLite file unless supplied externally. A privileged host attacker can steal key/data, remove DB triggers, truncate the audit log or forge a replacement chain; HMAC chain checks are not externally anchored. The app does **not** implement outbound-network data loss prevention, a WAF, DB server network firewall or full penetration-tested protection. Never expose demo credentials outside localhost. Use isolated OS accounts, backups, full-disk encryption and external log anchoring for further hardening.

## Test evidence

`npm test` runs the original banking workflow suite (login, RBAC, transfers, OTP, audit, freeze/unfreeze, registration) plus targeted security regression checks (cross-origin rejections, SQL injection strings, output minimization, invalid notes, SQL audit triggers). Node 22 may display a SQLite experimental warning.

## Presentation walkthrough

1. `npm start`, open localhost:3000. Sign in as Ali and transfer PKR 1,000 to Sara.
2. Confirm balances; retry the same request ID using integration tests to show idempotency.
3. As staff, freeze Ali's account; further transfers fail.
4. As admin, open audit events and integrity verification; show encrypted SQL fields using test code.
5. Enable OTP for Ali; on next login use the six-digit code logged in the terminal; attempt replay.
6. Run `npm test` and explain how `db.prepare(q).run(...values)` binds data safely.

## Files

- `server.mjs`: backend, SQLite schema, API, cryptography and authorization.
- `public/`: original SecureBank V2 browser UI (HTML, CSS, JavaScript).
- `test/bank.test.mjs`: end-to-end banking tests.
- `test/security.test.mjs`: attack regression tests.
- `.github/workflows/test.yml`: GitHub Actions test workflow.
- `SECURITY-REPORT.md`: security findings / safeguards / limitations.

See `.env.example` for optional settings. Do not commit `.env`, `.data/`, secret keys, or real customer records.
