import re
import os

from flask import Blueprint, request, jsonify, g

from backend.database.connection import (
    fetch_one, execute, transaction
)

from backend.security.crypto import (
    hash_password, verify_password,
    encrypt_data, generate_token, generate_hmac
)

from backend.services.auth import (
    authenticate, create_session, destroy_session,
    require_auth, public_user
)

from backend.services.audit import append_audit, log_event

from backend.services.otp import (
    create_challenge, verify_challenge
)

import secrets


auth_bp = Blueprint("auth", __name__, url_prefix="/api")


def get_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def valid_email(email):
    return (
        isinstance(email, str)
        and len(email) < 150
        and re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)
        is not None
    )


def valid_password(password):
    return (
        isinstance(password, str)
        and len(password) >= 12
        and len(password.encode("utf-8")) <= 72
    )


@auth_bp.post("/register")
def register():
    data = get_body()

    email = data.get("email")
    name = data.get("name")
    password = data.get("password")

    if not valid_email(email) or not valid_password(password):
        return jsonify(error="Invalid email or password"), 400

    if not isinstance(name, str) or not name.strip() or len(name) > 100:
        return jsonify(error="Invalid name"), 400

    email = email.lower().strip()

    if fetch_one(
        "SELECT id FROM users WHERE email=%s", (email,)
    ):
        return jsonify(error="Email already registered"), 409

    user_id = generate_token()
    account_id = generate_token()
    account_number = str(
        100000000000 + secrets.randbelow(900000000000)
    )

    with transaction() as cursor:
        cursor.execute(
            """
            INSERT INTO users
            (id,email,name,`pass`,role,otp,active)
            VALUES (%s,%s,%s,%s,%s,0,1)
            """,
            (
                user_id,
                email,
                encrypt_data(name.strip(), "user:" + user_id),
                hash_password(password),
                "CUSTOMER"
            )
        )

        cursor.execute(
            """
            INSERT INTO accounts
            (id,owner,lookup,details,balance,active)
            VALUES (%s,%s,%s,%s,0,1)
            """,
            (
                account_id,
                user_id,
                generate_hmac("account:" + account_number),
                encrypt_data(
                    {
                        "number": account_number,
                        "type": "SAVINGS",
                        "currency": "PKR"
                    },
                    "account:" + account_id
                )
            )
        )

        append_audit(
            cursor, user_id, "CUSTOMER_REGISTERED"
        )

    return jsonify(message="Account created. Sign in.")


@auth_bp.post("/login")
def login():
    data = get_body()

    email = data.get("email")
    password = data.get("password")

    if not valid_email(email):
        return jsonify(error="Invalid credentials"), 400

    if not isinstance(password, str) or len(password) > 128:
        return jsonify(error="Invalid credentials"), 400

    user = authenticate(email, password)

    if not user:
        log_event(None, "LOGIN_FAILED")
        return jsonify(error="Invalid credentials"), 401

    if user["otp"]:
        try:
            challenge = create_challenge(user, "LOGIN")
        except RuntimeError:
            return jsonify(error="OTP delivery unavailable"), 503

        log_event(user["id"], "OTP_ISSUED")

        return jsonify(challenge=challenge, demoMode=os.getenv("DEMO_MODE", "0") == "1")

    log_event(user["id"], "LOGIN_SUCCESS")

    return create_session(user)


@auth_bp.post("/otp")
def login_otp():
    data = get_body()
    challenge = data.get("challenge")
    code = data.get("code")

    if not isinstance(challenge, str) or len(challenge) != 64:
        return jsonify(error="Invalid challenge"), 400

    with transaction() as cursor:
        result = verify_challenge(
            cursor, challenge, code, "LOGIN"
        )

    if not result:
        log_event(None, "LOGIN_OTP_REJECTED")
        return jsonify(error="Invalid or expired OTP"), 401

    user = fetch_one(
        "SELECT * FROM users WHERE id=%s AND active=1",
        (result["owner"],)
    )

    if not user:
        return jsonify(error="Access denied"), 403

    log_event(user["id"], "OTP_VERIFIED")
    log_event(user["id"], "LOGIN_SUCCESS")

    return create_session(user)


@auth_bp.get("/me")
@require_auth()
def me():
    return jsonify(public_user(g.user))


@auth_bp.post("/logout")
@require_auth()
def logout():
    log_event(g.user["id"], "LOGOUT")
    return destroy_session()


@auth_bp.post("/security")
@require_auth()
def security():
    data = get_body()

    password = data.get("password")
    enabled = data.get("otp")

    if not isinstance(enabled, bool):
        return jsonify(error="Invalid OTP setting"), 400

    if not isinstance(password, str) or len(password) > 128:
        return jsonify(error="Current password required"), 400

    if not verify_password(password, g.user["pass"]):
        return jsonify(error="Incorrect password"), 401

    with transaction() as cursor:
        cursor.execute(
            "UPDATE users SET otp=%s WHERE id=%s",
            (int(enabled), g.user["id"])
        )

        cursor.execute(
            "DELETE FROM challenges WHERE owner=%s AND purpose=%s",
            (g.user["id"], "LOGIN")
        )

        append_audit(
            cursor,
            g.user["id"],
            "OTP_SETTING_CHANGED",
            {"enabled": enabled}
        )

    return jsonify(ok=True)
