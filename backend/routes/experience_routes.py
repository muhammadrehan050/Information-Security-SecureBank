"""Customer convenience features; every query is scoped to the current owner."""
import re
import time
from flask import Blueprint, g, jsonify, request
from backend.database.connection import fetch_all, transaction
from backend.security.crypto import encrypt_data, decrypt_data, generate_token
from backend.services.auth import require_auth
from backend.services.audit import append_audit

experience_bp = Blueprint("experience", __name__, url_prefix="/api")


@experience_bp.get("/sessions")
@require_auth()
def sessions():
    rows = fetch_all(
        "SELECT id, expires FROM sessions WHERE owner=%s AND expires>%s ORDER BY expires DESC",
        (g.user["id"], int(time.time() * 1000)),
    )
    # Never return session hashes (even though tokens are independently hashed).
    return jsonify([{"current": row["id"] == g.user["session"], "expires": row["expires"]} for row in rows])


@experience_bp.post("/sessions/revoke-others")
@require_auth()
def revoke_others():
    with transaction() as cursor:
        cursor.execute("DELETE FROM sessions WHERE owner=%s AND id<>%s",
                       (g.user["id"], g.user["session"]))
        count = cursor.rowcount
        append_audit(cursor, g.user["id"], "SESSIONS_REVOKED", {"count": count})
    return jsonify(revoked=count)


@experience_bp.get("/beneficiaries")
@require_auth("CUSTOMER")
def beneficiaries():
    rows = fetch_all("SELECT id, details FROM beneficiaries WHERE owner=%s ORDER BY id", (g.user["id"],))
    return jsonify([{"id": row["id"], **decrypt_data(row["details"], "beneficiary:" + row["id"])} for row in rows])


@experience_bp.post("/beneficiaries")
@require_auth("CUSTOMER")
def save_beneficiary():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    name, number = data.get("name"), data.get("number")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or not isinstance(number, str) or not re.fullmatch(r"[0-9]{12}", number):
        return jsonify(error="Enter a name and a 12-digit account number"), 400
    owner, identifier = g.user["id"], generate_token()
    with transaction() as cursor:
        cursor.execute("SELECT COUNT(*) AS total FROM beneficiaries WHERE owner=%s", (owner,))
        if cursor.fetchone()["total"] >= 20:
            return jsonify(error="Maximum 20 beneficiaries"), 400
        cursor.execute("INSERT INTO beneficiaries (id, owner, details) VALUES (%s,%s,%s)",
                       (identifier, owner, encrypt_data({"name": name.strip(), "number": number}, "beneficiary:" + identifier)))
        append_audit(cursor, owner, "BENEFICIARY_ADDED", {"id": identifier})
    return jsonify(id=identifier), 201


@experience_bp.post("/beneficiaries/remove")
@require_auth("CUSTOMER")
def remove_beneficiary():
    data = request.get_json(silent=True)
    identifier = data.get("id") if isinstance(data, dict) else None
    if not isinstance(identifier, str) or not re.fullmatch(r"[a-f0-9]{64}", identifier):
        return jsonify(error="Invalid beneficiary"), 400
    with transaction() as cursor:
        cursor.execute("DELETE FROM beneficiaries WHERE id=%s AND owner=%s", (identifier, g.user["id"]))
        if not cursor.rowcount:
            return jsonify(error="Beneficiary not found"), 404
        append_audit(cursor, g.user["id"], "BENEFICIARY_REMOVED", {"id": identifier})
    return jsonify(ok=True)
