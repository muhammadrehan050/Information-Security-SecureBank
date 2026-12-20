"""Idempotent schema upgrade / fresh local demo setup. Run as an operator."""
import getpass
import os
import secrets
import shutil
import subprocess
from pathlib import Path
import mysql.connector
from dotenv import dotenv_values, set_key, load_dotenv

ROOT = Path(__file__).resolve().parents[2]
ENV = ROOT / ".env"


def configure():
    if not ENV.exists():
        ENV.touch(mode=0o600)
    values = dotenv_values(ENV)
    for name, value in {
        "DEMO_MODE": "1", "DB_PORT": "3306", "DB_USER": "securebank_app",
        "DB_PASSWORD": secrets.token_hex(24), "SECRET_KEY": secrets.token_hex(32),
        "ENCRYPTION_KEY": secrets.token_hex(32),
    }.items():
        if not values.get(name):
            # If a legacy key exists, preserve old ciphertext compatibility.
            legacy = ROOT / ".data" / "key"
            if name == "ENCRYPTION_KEY" and legacy.is_file():
                value = legacy.read_text().strip()
                if len(bytes.fromhex(value)) != 32:
                    raise ValueError("Invalid legacy encryption key")
            set_key(ENV, name, value)
    load_dotenv(ENV, override=True)
    if os.environ["DB_USER"] != "securebank_app":
        raise RuntimeError("Setup expects the dedicated securebank_app account")


def schema():
    from backend.database.connection import get_connection
    configure()
    root_password = getpass.getpass("MySQL root password (not stored): ")
    conn = mysql.connector.connect(host="127.0.0.1", port=int(os.environ["DB_PORT"]),
                                   user="root", password=root_password, autocommit=True)
    try:
        with conn.cursor() as cursor:
            cursor.execute("CREATE DATABASE IF NOT EXISTS securebank CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
            # Schema statements contain no user input; the fixed schema is trusted.
            for statement in (ROOT / "backend/database/schema.sql").read_text().split(";"):
                if statement.strip():
                    cursor.execute(statement)
            cursor.execute("CREATE USER IF NOT EXISTS 'securebank_app'@'localhost' IDENTIFIED BY %s",
                           (os.environ["DB_PASSWORD"],))
            # Synchronize the dedicated account password to the existing private .env.
            cursor.execute("ALTER USER 'securebank_app'@'localhost' IDENTIFIED BY %s",
                           (os.environ["DB_PASSWORD"],))
            # These exact grants cover the application's current operations.
            cursor.execute("GRANT SELECT, INSERT ON securebank.* TO 'securebank_app'@'localhost'")
            for table, rights in (("users", "UPDATE"), ("accounts", "UPDATE"),
                                  ("sessions", "DELETE"), ("challenges", "UPDATE, DELETE"),
                                  ("beneficiaries", "DELETE")):
                cursor.execute(f"GRANT {rights} ON securebank.`{table}` TO 'securebank_app'@'localhost'")
    finally:
        conn.close()
    check = get_connection()
    check.close()
    print("Schema ready. Existing users, balances and audit rows preserved.")


def certificate():
    data = ROOT / ".data"
    data.mkdir(mode=0o700, exist_ok=True)
    cert, key = data / "cert.pem", data / "private.key"
    if cert.exists() and key.exists():
        print("Existing HTTPS certificate retained.")
        return
    if cert.exists() or key.exists():
        raise RuntimeError("Incomplete TLS keypair; repair it before continuing")
    subprocess.run(['node', str(ROOT / 'backend/security/create_cert.cjs')], check=True)
    key.chmod(0o600)
    print("Local self-signed HTTPS certificate generated.")


if __name__ == "__main__":
    schema()
    certificate()
