# SecureBank — Secure Banking Account Management System

Academic simulation. No real funds or personal data should be used.

## Run in VS Code (Windows, macOS or Linux)
1. Install Node.js 22.13 or later (Node 22 LTS recommended).
2. Extract the ZIP and open the SecureBank folder in VS Code.
3. Open Terminal > New Terminal. Run `node -v`, then `npm start`.
4. Open http://localhost:3000. No npm install, Docker, or external database required.
5. To stop, press Ctrl+C. To run integration tests, use `npm test` in a separate terminal.

Optional: copy `.env.example` to `.env` to customize settings. VS Code F5 also starts the application. The first startup creates the local SQLite database, encryption key and demo accounts under `.data/`. Stop the server before deleting `.data/` to reset the demo (all local records will be lost).

## Demo accounts
All four demo users have password `DemoBank!2026`.

| Email | Role | Account | Initial balance |
|---|---|---|---|
| ali@securebank.test | Customer | 100000000001 | PKR 150,000 |
| sara@securebank.test | Customer | 100000000002 | PKR 75,000 |
| staff@securebank.test | Bank staff | — | — |
| admin@securebank.test | Admin | — | — |

## Presentation walkthrough
1. Sign in as Ali; transfer PKR 1,000 to Sara. Confirm and note the reference. Check the balance and history.
2. Sign out and sign in as Sara. Confirm the incoming transaction and balance.
3. Try a transfer exceeding the available balance; verify that neither balance changes.
4. Enable two-step verification in Security Center using the current password. Sign out and sign back in. Read the demo OTP from the server terminal; enter it in the browser. Wrong codes are rejected, codes expire in five minutes, and valid codes cannot be reused.
5. Sign in as staff and freeze an account. Staff cannot transfer funds or read the admin security log.
6. Sign in as admin, review audit events and the HMAC integrity indicator. Admin may disable users and revoke their sessions.
7. Run `npm test` to demonstrate server-side role and ownership enforcement, transfer consistency, OTP replay rejection, encrypted storage and audit append-only triggers.

## Architecture
Browser UI (HTML/CSS/JavaScript) -> same-origin HTTP JSON API (Node.js) -> SQLite (prepared statements, foreign keys, constraints, WAL and atomic transactions).

### Database ERD
```mermaid
erDiagram
 USERS ||--o{ ACCOUNTS : owns
 USERS ||--o{ SESSIONS : authenticates
 USERS ||--o{ CHALLENGES : verifies
 ACCOUNTS ||--o{ TRANSFERS : sends
 ACCOUNTS ||--o{ TRANSFERS : receives
 USERS o|--o{ AUDIT : performs
```

## Security requirements
| Requirement | Implementation |
|---|---|
| Customer accounts | Registration, savings/current accounts, balances, freeze/unfreeze |
| Transactions | Internal transfers, history, insufficient-funds checks, integer paisa, atomic debit/credit, request ID deduplication |
| Authentication | Salted scrypt password hashing; random opaque session tokens stored as hashes; HttpOnly SameSite cookies; eight-hour expiry |
| Optional OTP | Cryptographically generated six digits, HMAC storage, five-minute expiry, five attempts, one-time consumption; terminal delivery for local demo |
| Cryptography | AES-256-GCM with random nonce, authentication tag and contextual associated data; HMAC account lookup and audit chain |
| Authorization | Customer ownership checks; separate staff/admin APIs; registration never accepts a privileged role |
| Database security | Parameterized SQL, constraints, foreign keys, transaction rollback, local key file, ignored runtime data |
| Audit | Encrypted event details, linked HMAC digests, update/delete prevention triggers, admin viewer |

## Role matrix
| Action | Customer | Staff | Admin |
|---|---|---|---|
| Own accounts and transfers | Yes | No | No |
| Freeze/unfreeze accounts | No | Yes | Yes |
| View masked account directory | No | Yes | Yes |
| Disable/enable users | No | No | Yes |
| Review audit trail | No | No | Yes |
| Manage own OTP | Yes | Yes | Yes |

## API
Public POST: `/api/register`, `/api/login`, `/api/otp`.
Authenticated GET: `/api/me`; POST: `/api/logout`, `/api/security`.
Customer GET: `/api/accounts`, `/api/history`; POST: `/api/accounts`, `/api/transfer`.
Staff/admin GET: `/api/staff`; POST: `/api/account-status`.
Admin GET: `/api/admin`; POST: `/api/user-status`.
Transfer amounts are integer paisa (PKR 1 = 100). The UI converts amounts automatically.

## GitHub
Create a new empty repository on GitHub, then from this folder run:
```sh
git init
git add .
git commit -m "Initial SecureBank implementation with security tests"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/securebank.git
git push -u origin main
```
The GitHub Actions workflow runs integration tests on pushes and pull requests. `.env`, `.data`, database files and keys are excluded from Git.

## Limitations and design decisions
This is a local academic prototype, not a production bank. Node.js built-ins and SQLite were selected in place of the earlier proposed NestJS/Next.js/PostgreSQL stack to enable a dependency-free run. OTP is displayed in the server terminal, not sent via email/SMS, so it demonstrates the OTP lifecycle rather than independent-factor delivery. Local HTTP is used; public deployment would require TLS, secure cookies, real OTP delivery and production provisioning. Account number, account type, customer name, transfer amount/note and audit payloads are field-encrypted; balances, email, IDs, status and timestamps remain readable for operational queries. The encryption key is stored separately from the database but on the same local machine by default. The HMAC chain detects modifications but cannot independently detect truncation of the end of the log; a privileged database operator can remove triggers. Rate limits are in-memory and reset on restart. Seeded credentials are public demo credentials; do not deploy with them. No deposits/withdrawals through external payment networks, password recovery or live financial integrations. Automated API tests do not replace browser testing, security review or penetration testing. Node 22 may display an experimental SQLite warning; this is expected.

## V2 interface update

The refreshed interface uses local CSS and JavaScript only. To upgrade an existing installation, replace only its public folder with the public folder from this archive while the server is stopped. Keep your existing .data folder and .env file (if present). Start with npm start.
