import json
from datetime import datetime, timezone

from backend.database.connection import transaction
from backend.security.crypto import (
    encrypt_data,
    decrypt_data,
    generate_hmac,
    verify_hmac
)


# ==========================================
# AUDIT DIGEST PAYLOAD
# ==========================================

def digest_payload(actor, action, details, created, prev):
    return json.dumps(
        [actor, action, details, created, prev],
        ensure_ascii=False,
        separators=(",", ":")
    )


# ==========================================
# APPEND-ONLY AUDIT LOGGING
# ==========================================

def append_audit(cursor, actor, action, info=None):

    # Concurrency is handled by the advisory lock
    # in database/connection.py.

    cursor.execute(
        "SELECT digest FROM audit "
        "ORDER BY seq DESC LIMIT 1"
    )

    last = cursor.fetchone()
    prev = last["digest"] if last else "GENESIS"

    created = datetime.now(timezone.utc).isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")

    details = encrypt_data(
        info if info is not None else {},
        "audit:" + action
    )

    digest = generate_hmac(
        digest_payload(
            actor, action, details, created, prev
        )
    )

    cursor.execute(
        """
        INSERT INTO audit
        (actor, action, details, created, prev, digest)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (
            actor,
            action,
            details,
            created,
            prev,
            digest
        )
    )


# ==========================================
# SECURITY EVENT LOGGING
# ==========================================

def log_event(actor, action, info=None):

    with transaction() as cursor:
        append_audit(cursor, actor, action, info)


# ==========================================
# HMAC AUDIT CHAIN VERIFICATION
# ==========================================

def verify_audit():

    with transaction() as cursor:
        cursor.execute(
            "SELECT * FROM audit ORDER BY seq"
        )
        rows = cursor.fetchall()

    prev = "GENESIS"

    for row in rows:

        if row["prev"] != prev:
            return False

        payload = digest_payload(
            row["actor"],
            row["action"],
            row["details"],
            row["created"],
            row["prev"]
        )

        if not verify_hmac(payload, row["digest"]):
            return False

        prev = row["digest"]

    return True


# ==========================================
# RECENT AUDIT LOGS FOR ADMIN DASHBOARD
# ==========================================

def recent_logs():

    with transaction() as cursor:
        cursor.execute(
            "SELECT * FROM audit "
            "ORDER BY seq DESC LIMIT 100"
        )
        rows = cursor.fetchall()

    return [
        {
            "seq": row["seq"],
            "actor": row["actor"],
            "action": row["action"],
            "created": row["created"],
            "details": decrypt_data(
                row["details"],
                "audit:" + row["action"]
            )
        }
        for row in rows
    ]