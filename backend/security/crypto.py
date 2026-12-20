import os
import json
import hmac
import bcrypt
import hashlib
import secrets

from dotenv import load_dotenv
import subprocess
from pathlib import Path

load_dotenv()


def get_key():
    key = bytes.fromhex(os.environ["ENCRYPTION_KEY"])

    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")

    return key


# Bcrypt password hashing
def hash_password(password):
    data = password.encode("utf-8")

    if len(data) > 72:
        raise ValueError("Password exceeds bcrypt byte limit")

    return bcrypt.hashpw(
        data,
        bcrypt.gensalt(rounds=12)
    ).decode("utf-8")


# Password verification with legacy migration support
def verify_password(password, stored_hash):
    try:
        if stored_hash.startswith(("$2b$", "$2a$", "$2y$")):
            return bcrypt.checkpw(
                password.encode("utf-8"),
                stored_hash.encode("utf-8")
            )

        salt, expected = stored_hash.split(":", 1)

        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt.encode("utf-8"),
            n=16384,
            r=8,
            p=1,
            dklen=64,
            maxmem=64 * 1024 * 1024
        ).hex()

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError, AttributeError):
        return False


def needs_rehash(stored_hash):
    return not stored_hash.startswith("$2b$")


# AES-256-GCM encryption
def aes_operation(action, value, context):
    helper = Path(__file__).resolve().with_name('aes_helper.cjs')
    payload = json.dumps(dict(action=action, value=value, context=context, key=get_key().hex()))
    result = subprocess.run(['node', str(helper)], input=payload, capture_output=True, encoding='utf-8', timeout=10, shell=False)
    if result.returncode != 0:
        raise ValueError('Cryptographic operation failed')
    response = json.loads(result.stdout)
    if not response.get('success'):
        raise ValueError('Cryptographic operation failed')
    return response['result']


def encrypt_data(value, context):
    return aes_operation('encrypt', value, context)


def decrypt_data(value, context):
    return aes_operation('decrypt', value, context)


def generate_hmac(value):
    return hmac.new(
        get_key(),
        value.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def verify_hmac(value, expected):
    return hmac.compare_digest(
        generate_hmac(value),
        expected
    )


# Secure OTP generation
def generate_otp():
    return str(100000 + secrets.randbelow(900000))


# Secure session and challenge tokens
def generate_token():
    return secrets.token_hex(32)


def hash_token(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()