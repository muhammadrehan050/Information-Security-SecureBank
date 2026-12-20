# SecureBank v3.0 — security review and threat model

Scope: local academic banking; customer, bank staff, admin, MySQL app account and local operator are distinct roles. Trust boundaries are the browser/API, API/DB, crypto helper and local host.

| Risk | Implemented control | Remaining limitation |
|---|---|---|
| SQL injection | MySQL connector parameter binding; static SQL; schema constraints | Audit new queries and static migration identifier allowlist |
| CSRF / forged writes | JSON-only mutations, host allowlist, Origin and Fetch Metadata validation, Strict cookies | Local deployment only; not reverse-proxy hardened |
| Unauthorized access | Role checks, account ownership, session expiration, hashed session tokens, revocation | Operator/root can override DB |
| Credential theft | bcrypt, legacy scrypt rehash, secure HttpOnly cookie, optional login OTP | Demo OTP in terminal is not independent MFA |
| Payment abuse | Required session-bound OTP, attempts/expiry, atomic transfer, uniqueness, cap | No real ledger/reconciliation or chargebacks |
| Inbound data | 16 KiB body cap, validation, rate limits, generic 500 | Not a WAF or DDoS defense |
| Outbound exposure | Endpoint-scoped responses, no session hashes, masking, escaped HTML, CSP, no-store | Not egress firewall/DLP; authorized exports contain customer data |
| Database leak | AES-256-GCM selected fields, HMAC account lookup, least-privilege dedicated account | Balances/email plaintext; keys are local; no full-disk encryption |
| Audit changes | No-update/no-delete SQL triggers, HMAC chain, serialized writes | No external anchor; privileged truncation/forgery possible |
| Fraud indicators | Rule-based risk score using amount, daily frequency and new recipient, stored in encrypted audit details | Informational only, no ML or automated fraud decisions; limited dashboard window |
| Account isolation | Owner-scoped beneficiary queries and encrypted details; session revoke only current owner | No per-row database permissions; API must enforce scope |

The setup creates a restricted app account. Existing privileges are not automatically revoked; inspect SHOW GRANTS and remove any obsolete broader grant. Keep .env, certificates, keys and database backups outside Git; protect filesystem access and retain backup copies of encryption keys. TLS certificate is self-signed for localhost; restrict access. No production use. Rate limits are in memory, and the advisory lock serializes database operations for consistency rather than scalability.

## Explainable risk model

40 points: PKR 50,000 or more; 35 points: at least 3 prior UTC-day outbound transfers; 25 points: first transfer to recipient. LOW <35, MEDIUM 35–59, HIGH >=60. This is a transparent educational rule set, not a calibrated fraud probability. All transfers still require OTP regardless of score. Rejected authenticated requests and OTP failures create audit alerts without storing passwords, tokens, OTPs or raw input.

## Verification

- Python unit and mocked-DB API suite: cryptography, risk rules, origin/host, RBAC, parameter binding and session response minimization.
- Optional disposable live MySQL suite: bootstrap, registration seed, payment OTP, replay, conservation, beneficiaries, session revocation and audit chain.
- Legacy SQLite regression tests are retained separately.
- Browser regression: manually verify OTP UI, wrong-code handling, statements and role screens on local HTTPS. No assertion of production security certification.
