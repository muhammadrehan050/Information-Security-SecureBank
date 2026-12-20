# SecureBank v3.0 · Secure Banking Account Management System

A local academic banking simulation with a Python Flask API, MySQL/InnoDB storage, a responsive vanilla HTML/CSS/JavaScript client, bcrypt authentication, AES-256-GCM protected fields and transaction-bound OTPs. No real funds, real email or real banking integrations are required.

## Features

- Customers: registration, login, account opening and balances, payment verification, recent history and CSV/PDF-printable statements and receipts, encrypted saved beneficiaries.
- Account security: optional login OTP, mandatory transfer OTP, other-session revocation, frozen accounts, and owner-scoped access.
- Staff: masked account administration and freeze/unfreeze.
- Admin: customer activation, security operations dashboard, HMAC-linked audit events, rejection counts and explainable transaction risk flags.
- UI: responsive cards and navigation, light/dark preference, cash-flow summary, real activity tables.
- Payments: integer paisa, atomic debit and credit, unique request IDs, UTC daily debit limit (PKR 1,000,000), five OTP attempts, five-minute expiry and session binding.

## Quick start (Windows CMD)

Prerequisites: Python 3.10+ (3.12 in CI), Node.js 24, MySQL 8.4 running on localhost; npm for local TLS certificate generation. Node is used as an AES helper, not as the primary backend.

For a **new installation**:

```cmd
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
npm ci
python -m backend.database.setup
python -m backend.database.seed
python app.py
```

Setup prompts for the local MySQL root password (not stored), creates the dedicated schema/account/grants, and saves random secrets only to the ignored .env. The optional seed only inserts synthetic demo records into an empty users table. A self-signed local HTTPS certificate is generated using Node.js selfsigned.

For an **existing v2 installation**: back up MySQL, the old database and .env/key in a private protected location first. Stop the application, keep the existing .env and .data, pull the latest commit and then run:

```cmd
python -m pip install -r requirements.txt
npm ci
python -m backend.database.setup
python app.py
```

Setup adds the beneficiaries table/grants without deleting existing banking rows, keeps existing encryption keys and does not reset balances. Do not seed or migrate an already populated database. If using an existing custom database app account, manually apply schema and permissions instead. If it was previously granted broader privileges, review/revoke those separately.

Visit **https://127.0.0.1:5000**. A locally generated self-signed certificate is not publicly trusted; verify its fingerprint or trust it only within your local demo environment. Run npm ci before setup, or provide existing TLS_CERT and TLS_KEY paths in .env. Do not disable HTTPS or browser protections system-wide.

Example synthetic users (only on new demo seed):

| Email | Role |
| --- | --- |
| ali@securebank.test | Customer |
| sara@securebank.test | Customer |
| staff@securebank.test | Bank staff |
| admin@securebank.test | Admin |

Demo password: `DemoBank!2026`. Keep this system on localhost and never use these accounts with real data. In demo mode, OTPs are displayed in the local server terminal as simulated email, never returned by an API. Live SMTP is optional and not needed for this assignment.

## Architecture

```mermaid
flowchart TD
    A[Browser · HTML CSS JS] -->|HTTPS JSON| B[Flask request boundary]
    B --> C[Authentication · roles · ownership]
    C --> D[Banking and experience routes]
    D --> E[OTP / audit / risk services]
    D --> F[Parameterized MySQL data access]
    E --> F
    E --> G[Node AES-GCM helper]
    F --> H[(MySQL InnoDB)]
```

Six logical defense layers: request boundary, authentication, authorization, banking rules, database/cryptography, audit/monitoring. These are overlapping application defenses, not six physical network firewalls.

```mermaid
erDiagram
    USERS ||--o{ ACCOUNTS : owns
    USERS ||--o{ SESSIONS : authenticates
    USERS ||--o{ CHALLENGES : verifies
    USERS ||--o{ BENEFICIARIES : saves
    ACCOUNTS ||--o{ TRANSFERS : sends
    ACCOUNTS ||--o{ TRANSFERS : receives
    USERS ||--o{ AUDIT : actor_optional
```

Selected private fields are AES-GCM encrypted: user names, account details, transaction notes/amounts, OTP payloads, beneficiaries and audit details. Emails, balances, IDs, timestamps and some metadata remain plaintext. See [security report](SECURITY-REPORT.md).

## Testing

```cmd
python -m pytest -q tests
node --check public/app.js
npm test
```

Default Python tests are local unit/API tests with mocked database access where noted; they do not modify your existing DB. The separate MySQL integration test requires an explicitly enabled disposable database (see GitHub workflow); it refuses a nonempty schema. The legacy Node/SQLite tests remain as regression coverage of the v1.1 backend, not evidence of Flask/MySQL behavior. The legacy backend is not the recommended v3 entry point.

## Demonstration

1. Sign in as Ali. Open an account, save Sara's account number and initiate a small simulated payment.
2. Verify that the balance is unchanged before OTP verification; enter the code from your local terminal. Review the receipt and transaction history.
3. Save a statement using the browser print-to-PDF option or download CSV.
4. Open a second browser session and revoke it from Security center.
5. Sign in as staff to demonstrate account freeze. Sign in as admin to inspect actual audit events and integrity, payment risk rules and rejected activity.
6. Run tests and show prepared parameter binding, encrypted fields and append-only audit triggers.

This is a classroom project, not a production bank or a penetration-tested payment service.
