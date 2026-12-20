from flask import Blueprint, request, jsonify, g

from backend.database.connection import (
    fetch_one, fetch_all, transaction
)

from backend.security.crypto import decrypt_data

from backend.services.auth import (
    require_auth, public_user
)

from backend.services.audit import (
    append_audit, verify_audit, recent_logs
)


admin_bp = Blueprint(
    "admin", __name__, url_prefix="/api"
)


def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@admin_bp.get("/staff")
@require_auth("BANK_STAFF", "ADMIN")
def staff_dashboard():

    rows = fetch_all(
        """
        SELECT a.id, a.owner, a.active,
               a.details, u.email
        FROM accounts a
        JOIN users u ON a.owner=u.id
        """
    )

    results = []

    for row in rows:
        details = decrypt_data(
            row["details"],
            "account:" + row["id"]
        )

        results.append({
            "id": row["id"],
            "email": row["email"],
            "active": bool(row["active"]),
            "number": "****" + details["number"][-4:]
        })

    return jsonify(results)


@admin_bp.post("/account-status")
@require_auth("BANK_STAFF", "ADMIN")
def account_status():

    data = body()
    account_id = data.get("id")
    active = data.get("active")

    if (
        not isinstance(account_id, str)
        or len(account_id) != 64
        or not isinstance(active, bool)
    ):
        return jsonify(error="Invalid account status"), 400

    with transaction() as cursor:

        cursor.execute(
            "SELECT id FROM accounts WHERE id=%s FOR UPDATE",
            (account_id,)
        )

        if not cursor.fetchone():
            return jsonify(error="Account not found"), 404

        cursor.execute(
            "UPDATE accounts SET active=%s WHERE id=%s",
            (int(active), account_id)
        )

        append_audit(
            cursor,
            g.user["id"],
            "ACCOUNT_STATUS_CHANGED",
            {
                "id": account_id,
                "active": active
            }
        )

    return jsonify(ok=True)


@admin_bp.get("/admin")
@require_auth("ADMIN")
def admin_dashboard():

    users = fetch_all(
        "SELECT * FROM users"
    )

    accounts = fetch_one(
        "SELECT COUNT(*) AS total FROM accounts"
    )

    transfers = fetch_one(
        "SELECT COUNT(*) AS total FROM transfers"
    )

    failed = fetch_one(
        "SELECT COUNT(*) AS total FROM audit WHERE action=%s",
        ("LOGIN_FAILED",)
    )

    return jsonify(
        integrity=verify_audit(),
        users=[public_user(user) for user in users],
        accounts=accounts["total"],
        transfers=transfers["total"],
        failed=failed["total"],
        logs=recent_logs()
    )


@admin_bp.post("/user-status")
@require_auth("ADMIN")
def user_status():

    data = body()
    user_id = data.get("id")
    active = data.get("active")

    if (
        not isinstance(user_id, str)
        or len(user_id) != 64
        or not isinstance(active, bool)
        or user_id == g.user["id"]
    ):
        return jsonify(error="Invalid user status"), 400

    with transaction() as cursor:

        cursor.execute(
            "SELECT id FROM users WHERE id=%s FOR UPDATE",
            (user_id,)
        )

        if not cursor.fetchone():
            return jsonify(error="User not found"), 404

        cursor.execute(
            "UPDATE users SET active=%s WHERE id=%s",
            (int(active), user_id)
        )

        if not active:

            cursor.execute(
                "DELETE FROM sessions WHERE owner=%s",
                (user_id,)
            )

            cursor.execute(
                "DELETE FROM challenges WHERE owner=%s",
                (user_id,)
            )

        append_audit(
            cursor,
            g.user["id"],
            "USER_STATUS_CHANGED",
            {
                "id": user_id,
                "active": active
            }
        )

    return jsonify(ok=True)