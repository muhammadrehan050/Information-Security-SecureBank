import os
import re
import time
import hmac
import secrets

from datetime import datetime, timezone, timedelta

from flask import Blueprint, request, jsonify, g

from backend.database.connection import (
    fetch_one, fetch_all, transaction
)

from backend.security.crypto import (
    encrypt_data, decrypt_data,
    generate_token, generate_hmac
)

from backend.services.auth import require_auth
from backend.services.audit import append_audit
from backend.services.risk import assess_transfer
from backend.services.otp import (
    create_challenge, verify_challenge
)

bank_bp = Blueprint(
    "bank", __name__, url_prefix="/api"
)


# ==========================================
# REQUEST VALIDATION
# ==========================================

def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


# ==========================================
# ACCOUNT DATA DECRYPTION
# ==========================================

def account_view(account):

    details = decrypt_data(
        account["details"],
        "account:" + account["id"]
    )

    return {
        "id": account["id"],
        **details,
        "balance": account["balance"],
        "active": bool(account["active"])
    }


# ==========================================
# CUSTOMER ACCOUNTS
# ==========================================

@bank_bp.get("/accounts")
@require_auth("CUSTOMER")
def accounts():

    rows = fetch_all(
        "SELECT * FROM accounts WHERE owner=%s",
        (g.user["id"],)
    )

    return jsonify(
        [account_view(row) for row in rows]
    )


# ==========================================
# CREATE BANK ACCOUNT
# ==========================================

@bank_bp.post("/accounts")
@require_auth("CUSTOMER")
def create_account():

    account_type = body().get("type")

    if account_type not in ("SAVINGS", "CURRENT"):
        return jsonify(error="Invalid account type"), 400

    owner = g.user["id"]
    account_id = generate_token()

    number = str(
        100000000000 + secrets.randbelow(900000000000)
    )

    with transaction() as cursor:

        cursor.execute(
            "SELECT active FROM users WHERE id=%s FOR UPDATE",
            (owner,)
        )

        user = cursor.fetchone()

        if not user or not user["active"]:
            return jsonify(error="Access denied"), 403

        cursor.execute(
            "SELECT COUNT(*) AS total FROM accounts WHERE owner=%s",
            (owner,)
        )

        if cursor.fetchone()["total"] >= 5:
            return jsonify(error="Maximum five accounts"), 400

        cursor.execute(
            """
            INSERT INTO accounts
            (id,owner,lookup,details,balance,active)
            VALUES (%s,%s,%s,%s,0,1)
            """,
            (
                account_id,
                owner,
                generate_hmac("account:" + number),
                encrypt_data(
                    {
                        "number": number,
                        "type": account_type,
                        "currency": "PKR"
                    },
                    "account:" + account_id
                )
            )
        )

        append_audit(
            cursor,
            owner,
            "ACCOUNT_CREATED",
            {"id": account_id}
        )

    return jsonify(id=account_id)


# ==========================================
# INITIATE MONEY TRANSFER
# ==========================================

@bank_bp.post("/transfer")
@require_auth("CUSTOMER")
def request_transfer():

    data = body()

    sender = data.get("sender")
    recipient = data.get("recipient")
    amount = data.get("amount")
    request_id = data.get("requestId")
    note = data.get("note", "")

    if (
        not isinstance(sender, str)
        or not re.fullmatch(r"[a-f0-9]{64}", sender)
        or not isinstance(recipient, str)
        or not re.fullmatch(r"[0-9]{12}", recipient)
        or type(amount) is not int
        or not 0 < amount <= 100000000
        or not isinstance(request_id, str)
        or not re.fullmatch(
            r"[a-zA-Z0-9-]{16,80}", request_id
        )
        or not isinstance(note, str)
        or len(note) > 140
    ):
        return jsonify(error="Invalid transfer details"), 400

    # Verify source account ownership

    source = fetch_one(
        """
        SELECT * FROM accounts
        WHERE id=%s AND owner=%s AND active=1
        """,
        (sender, g.user["id"])
    )

    if not source:
        return jsonify(error="Source account denied"), 403

    # Verify recipient account

    target = fetch_one(
        """
        SELECT a.* FROM accounts a
        JOIN users u ON a.owner=u.id
        WHERE a.lookup=%s
        AND a.active=1
        AND u.active=1
        """,
        (generate_hmac("account:" + recipient),)
    )

    if not target or target["id"] == source["id"]:
        return jsonify(error="Invalid recipient"), 400

    # Prevent duplicate requests

    existing = fetch_one(
        "SELECT id FROM transfers WHERE request_id=%s",
        (request_id,)
    )

    if existing:
        return jsonify(error="Duplicate transaction request"), 409

    # Verify available balance

    if source["balance"] < amount:
        return jsonify(error="Insufficient balance"), 400

    # Bind transaction OTP to authenticated session

    payload = {
        "sender": source["id"],
        "receiver": target["id"],
        "amount": amount,
        "note": note,
        "request_id": request_id,
        "session": g.user["session"]
    }

    # Mandatory OTP generation

    try:

        challenge = create_challenge(
            g.user,
            "TRANSFER",
            payload
        )

    except RuntimeError:

        return jsonify(
            error="OTP delivery unavailable"
        ), 503

    demo_mode = os.getenv("DEMO_MODE", "0") == "1"

    message = (
        "OTP generated. Check the simulated email in the server terminal."
        if demo_mode
        else "Verification code sent to your email."
    )

    return jsonify(
        otpRequired=True,
        challenge=challenge,
        demoMode=demo_mode,
        message=message
    )


# ==========================================
# VERIFY OTP AND EXECUTE MONEY TRANSFER
# ==========================================

@bank_bp.post("/transfer/verify")
@require_auth("CUSTOMER")
def verify_transfer():

    data = body()

    challenge = data.get("challenge")
    code = data.get("code")
    owner = g.user["id"]
    session_id = g.user["session"]

    if (
        not isinstance(challenge, str)
        or not re.fullmatch(r"[a-f0-9]{64}", challenge)
    ):
        return jsonify(error="Invalid challenge"), 400

    with transaction() as cursor:

        # Revalidate authenticated session

        cursor.execute(
            """
            SELECT s.id
            FROM sessions s
            JOIN users u ON s.owner=u.id
            WHERE s.id=%s
            AND s.owner=%s
            AND s.expires>%s
            AND u.active=1
            AND u.role='CUSTOMER'
            """,
            (
                session_id,
                owner,
                int(time.time() * 1000)
            )
        )

        if not cursor.fetchone():
            return jsonify(error="Session expired"), 401

        # Verify challenge ownership and session
        # before consuming OTP or counting attempts.

        cursor.execute(
            """
            SELECT payload FROM challenges
            WHERE id=%s
            AND owner=%s
            AND purpose='TRANSFER'
            """,
            (challenge, owner)
        )

        challenge_row = cursor.fetchone()

        if not challenge_row:
            return jsonify(error="Invalid challenge"), 401

        challenge_payload = decrypt_data(
            challenge_row["payload"],
            "otp:" + challenge
        )

        bound_session = challenge_payload.get("session")

        if (
            not isinstance(bound_session, str)
            or not hmac.compare_digest(
                bound_session,
                session_id
            )
        ):
            append_audit(cursor, owner, "CROSS_SESSION_OTP_BLOCKED")
            return jsonify(
                error="OTP belongs to another session"
            ), 403

        # Verify mandatory transaction OTP

        result = verify_challenge(
            cursor,
            challenge,
            code,
            "TRANSFER",
            owner=owner
        )

        if not result:
            append_audit(cursor, owner, "TRANSFER_OTP_REJECTED")
            return jsonify(
                error="Invalid or expired OTP"
            ), 401

        payload = result["payload"]

        sender = payload["sender"]
        receiver = payload["receiver"]
        amount = payload["amount"]
        request_id = payload["request_id"]

        # Lock accounts in deterministic order

        cursor.execute(
            """
            SELECT * FROM accounts
            WHERE id IN (%s,%s)
            ORDER BY id FOR UPDATE
            """,
            (sender, receiver)
        )

        locked = {
            row["id"]: row
            for row in cursor.fetchall()
        }

        source = locked.get(sender)
        target = locked.get(receiver)

        # Verify sender ownership again

        if not source or source["owner"] != owner:
            return jsonify(
                error="Source account denied"
            ), 403

        if not target or sender == receiver:
            return jsonify(error="Invalid recipient"), 400

        # Verify active customer accounts

        cursor.execute(
            """
            SELECT id FROM users
            WHERE id IN (%s,%s)
            AND active=1
            ORDER BY id FOR UPDATE
            """,
            (owner, target["owner"])
        )

        active_users = {
            row["id"]
            for row in cursor.fetchall()
        }

        if owner not in active_users:
            return jsonify(error="User disabled"), 403

        # Duplicate transaction prevention

        cursor.execute(
            """
            SELECT id FROM transfers
            WHERE request_id=%s
            """,
            (request_id,)
        )

        if cursor.fetchone():
            return jsonify(
                error="Duplicate transaction request"
            ), 409

        # Frozen account protection

        if (
            not source["active"]
            or not target["active"]
            or target["owner"] not in active_users
        ):
            return jsonify(
                error="Account unavailable"
            ), 403

        # Validate transaction amount again

        if type(amount) is not int or not 0 < amount <= 100000000:
            return jsonify(error="Invalid amount"), 400

        # Insufficient balance protection

        if source["balance"] < amount:
            return jsonify(
                error="Insufficient balance"
            ), 400

        if target["balance"] + amount > 9007199254740991:
            return jsonify(
                error="Balance limit exceeded"
            ), 400

        # Enforce a customer-wide UTC daily debit cap under the transaction lock.
        today_utc = datetime.now(timezone.utc).date()
        day = today_utc.isoformat()
        tomorrow = (today_utc + timedelta(days=1)).isoformat()
        cursor.execute(
            """SELECT t.id, t.details FROM transfers t JOIN accounts a
            ON a.id=t.sender WHERE a.owner=%s AND t.created >= %s AND t.created < %s""",
            (owner, day, tomorrow),
        )
        today = cursor.fetchall()
        total = sum(decrypt_data(t["details"], "transfer:" + t["id"])["amount"] for t in today)
        if total + amount > 100_000_000:
            append_audit(cursor, owner, "DAILY_LIMIT_BLOCKED", {"amount": amount})
            return jsonify(error="Daily debit limit of PKR 1,000,000 exceeded"), 400
        cursor.execute(
            """SELECT t.id FROM transfers t JOIN accounts a ON a.id=t.sender
            WHERE a.owner=%s AND t.receiver=%s LIMIT 1""", (owner, receiver)
        )
        risk = assess_transfer(amount, len(today), cursor.fetchone() is None)

        transfer_id = generate_token()

        # Atomic debit

        cursor.execute(
            """
            UPDATE accounts
            SET balance=balance-%s
            WHERE id=%s
            """,
            (amount, sender)
        )

        # Atomic credit

        cursor.execute(
            """
            UPDATE accounts
            SET balance=balance+%s
            WHERE id=%s
            """,
            (amount, receiver)
        )

        created = datetime.now(
            timezone.utc
        ).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z")

        # Encrypted transaction record

        cursor.execute(
            """
            INSERT INTO transfers
            (id,sender,receiver,details,created,request_id)
            VALUES (%s,%s,%s,%s,%s,%s)
            """,
            (
                transfer_id,
                sender,
                receiver,
                encrypt_data(
                    {
                        "amount": amount,
                        "note": payload["note"]
                    },
                    "transfer:" + transfer_id
                ),
                created,
                request_id
            )
        )

        # Append-only encrypted security audit

        append_audit(
            cursor,
            owner,
            "TRANSFER_SUCCESS",
            {
                "id": transfer_id,
                "amount": amount,
                "otp_verified": True,
                "session_verified": True,
                "risk": risk
            }
        )

    return jsonify(
        reference=transfer_id,
        message="Transfer successfully completed",
        risk=risk
    )


# ==========================================
# CUSTOMER TRANSACTION HISTORY
# ==========================================

@bank_bp.get("/history")
@require_auth("CUSTOMER")
def history():

    owner = g.user["id"]

    rows = fetch_all(
        """
        SELECT t.*,
               a.owner AS sender_owner,
               z.owner AS receiver_owner
        FROM transfers t
        JOIN accounts a ON t.sender=a.id
        JOIN accounts z ON t.receiver=z.id
        WHERE a.owner=%s OR z.owner=%s
        ORDER BY t.created DESC
        LIMIT 200
        """,
        (owner, owner)
    )

    results = []

    for row in rows:

        details = decrypt_data(
            row["details"],
            "transfer:" + row["id"]
        )

        if row["sender_owner"] == owner:

            direction = (
                "INTERNAL"
                if row["receiver_owner"] == owner
                else "OUT"
            )

        else:
            direction = "IN"

        results.append({
            "id": row["id"],
            "created": row["created"],
            "direction": direction,
            **details
        })

    return jsonify(results)
