import time
from functools import wraps

from flask import request, jsonify, g

from backend.database.connection import (
    fetch_one, execute, transaction
)
from backend.security.crypto import (
    hash_password, verify_password, needs_rehash,
    encrypt_data, decrypt_data, generate_token,
    hash_token, generate_hmac
)


def public_user(user):
    return {
        "id": user["id"],
        "email": user["email"],
        "name": decrypt_data(
            user["name"], "user:" + user["id"]
        ),
        "role": user["role"],
        "otp": bool(user["otp"]),
        "active": bool(user["active"])
    }


def authenticate(email, password):
    user = fetch_one(
        "SELECT * FROM users WHERE email=%s",
        (email.lower(),)
    )

    if not user or not user["active"]:
        return None

    if not verify_password(password, user["pass"]):
        return None

    if needs_rehash(user["pass"]):
        if len(password.encode("utf-8")) <= 72:
            execute(
                "UPDATE users SET `pass`=%s "
                "WHERE id=%s AND `pass`=%s",
                (
                    hash_password(password),
                    user["id"],
                    user["pass"]
                )
            )

    return user


def create_session(user):
    token = generate_token()

    execute(
        "INSERT INTO sessions "
        "(id, owner, expires) VALUES (%s,%s,%s)",
        (
            hash_token(token),
            user["id"],
            int(time.time() * 1000) + 28800000
        )
    )

    response = jsonify(public_user(user))

    response.set_cookie(
        "sid",
        token,
        httponly=True,
        secure=True,
        samesite="Strict",
        max_age=28800,
        path="/"
    )

    return response


def current_user():
    token = request.cookies.get("sid")

    if not token or len(token) != 64:
        return None

    return fetch_one(
        """
        SELECT u.*, s.id AS session
        FROM sessions s
        JOIN users u ON u.id=s.owner
        WHERE s.id=%s
        AND s.expires>%s
        AND u.active=1
        """,
        (
            hash_token(token),
            int(time.time() * 1000)
        )
    )


def require_auth(*roles):
    def decorator(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            user = current_user()

            if not user:
                return jsonify(
                    error="Sign in required"
                ), 401

            if roles and user["role"] not in roles:
                return jsonify(
                    error="Access denied"
                ), 403

            g.user = user

            return function(*args, **kwargs)

        return wrapper

    return decorator


def destroy_session():
    token = request.cookies.get("sid")

    if token:
        execute(
            "DELETE FROM sessions WHERE id=%s",
            (hash_token(token),)
        )

    response = jsonify(ok=True)

    response.delete_cookie(
        "sid",
        path="/",
        secure=True,
        httponly=True,
        samesite="Strict"
    )

    return response