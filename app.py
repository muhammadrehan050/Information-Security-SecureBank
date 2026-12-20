import os
import time
from pathlib import Path

from flask import (
    Flask, request, jsonify,
    send_from_directory, g
)
from dotenv import load_dotenv
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.exceptions import HTTPException

from backend.database.connection import (
    fetch_one, fetch_all, execute, transaction
)
from backend.security.crypto import (
    hash_password, verify_password, needs_rehash,
    encrypt_data, decrypt_data, generate_hmac,
    generate_token, hash_token, generate_otp
)

load_dotenv()

ROOT = Path(__file__).resolve().parent

app = Flask(__name__, static_folder=None)

app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    MAX_CONTENT_LENGTH=16384,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Strict",
    DEBUG=False
)

# ==========================================
# GLOBAL RATE LIMITING
# ==========================================

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["300 per minute"],
    storage_uri="memory://"
)


# ==========================================
# INBOUND REQUEST PROTECTION
# ==========================================

@app.before_request
def protect_requests():
    if request.host not in {
        "localhost:5000", "127.0.0.1:5000"
    }:
        return jsonify(error="Invalid host"), 403

    if request.method in {"POST", "PUT", "DELETE", "PATCH"}:
        if not request.is_json:
            return jsonify(error="JSON required"), 415

        origin = request.headers.get("Origin")
        site = request.headers.get("Sec-Fetch-Site")

        if origin and origin != request.host_url.rstrip("/"):
            return jsonify(error="Origin denied"), 403

        if site and site != "same-origin":
            return jsonify(error="Cross-site request denied"), 403

        if request.cookies and not origin and site != "same-origin":
            return jsonify(error="Origin required"), 403


# ==========================================
# RESPONSE SECURITY HEADERS
# ==========================================

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'self'"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=86400"
    if getattr(g, "user", None) and response.status_code in (400, 403, 409):
        try:
            from backend.services.audit import log_event
            log_event(g.user["id"], "REQUEST_REJECTED", {"endpoint": request.endpoint, "status": response.status_code})
        except Exception:
            app.logger.warning("Security event could not be recorded")
    return response


# ==========================================
# SECURE ERROR HANDLING
# ==========================================

@app.errorhandler(Exception)
def handle_error(error):
    if isinstance(error, HTTPException):
        response = error.get_response()
        response.data = app.json.dumps({"error": error.name})
        response.content_type = "application/json"
        return response

    app.logger.error(
        "Request failed: %s", type(error).__name__
    )
    return jsonify(error="Internal server error"), 500


# ==========================================
# FRONTEND STATIC FILES
# ==========================================

@app.get("/")
def index():
    return send_from_directory(ROOT / "public", "index.html")


@app.get("/app.js")
def javascript():
    return send_from_directory(ROOT / "public", "app.js")


@app.get("/style.css")
def stylesheet():
    return send_from_directory(ROOT / "public", "style.css")


# ==========================================
# DATABASE HEALTH CHECK
# ==========================================

@app.get("/api/health")
def health():
    fetch_one("SELECT 1 AS connected")

    return jsonify(
        status="ok",
        service="SecureBank v3.0",
        backend="Python Flask",
        database="MySQL"
    )


# ==========================================
# API BLUEPRINT IMPORTS
# ==========================================

from backend.routes.auth_routes import auth_bp
from backend.routes.bank_routes import bank_bp
from backend.routes.admin_routes import admin_bp
from backend.routes.experience_routes import experience_bp


# ==========================================
# ENDPOINT SECURITY RATE LIMITS
# ==========================================

limiter.limit("60 per minute")(auth_bp)
limiter.limit("30 per minute")(bank_bp)
limiter.limit("30 per minute")(admin_bp)


# ==========================================
# API BLUEPRINT REGISTRATION
# ==========================================

app.register_blueprint(auth_bp)
app.register_blueprint(bank_bp)
app.register_blueprint(admin_bp)
limiter.limit("30 per minute")(experience_bp)
app.register_blueprint(experience_bp)


# ==========================================
# SENSITIVE ENDPOINT RATE LIMITS
# ==========================================

endpoint_limits = {
    "auth.login": "5 per minute",
    "auth.register": "3 per minute",
    "auth.login_otp": "10 per minute",
    "auth.security": "5 per minute",
    "bank.request_transfer": "5 per minute",
    "bank.verify_transfer": "10 per minute",
    "admin.account_status": "20 per minute",
    "admin.user_status": "10 per minute"
}

for endpoint, limit in endpoint_limits.items():
    app.view_functions[endpoint] = limiter.limit(
        limit,
        override_defaults=False
    )(app.view_functions[endpoint])


# ==========================================
# SECURE HTTPS SERVER
# ==========================================

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        ssl_context=(
            os.getenv("TLS_CERT", str(ROOT / ".data" / "cert.pem")),
            os.getenv("TLS_KEY", str(ROOT / ".data" / "private.key"))
        )
    )
