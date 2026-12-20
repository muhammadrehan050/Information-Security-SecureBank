import os
import ssl
import time
import smtplib
import hmac

from email.message import EmailMessage
from dotenv import load_dotenv

from backend.database.connection import transaction
from backend.security.crypto import (
    generate_otp,
    generate_token,
    generate_hmac,
    encrypt_data,
    decrypt_data
)

load_dotenv()


# ==========================================
# SIMULATED EMAIL GATEWAY
# ==========================================

def simulate_email(email, code, purpose):

    subject = (
        "Transaction Verification"
        if purpose == "TRANSFER"
        else "Login Verification"
    )

    print("\n" + "=" * 60)
    print("SECUREBANK - SIMULATED EMAIL GATEWAY")
    print("=" * 60)
    print("From: security@securebank.test")
    print(f"To: {email}")
    print(f"Subject: {subject}")
    print("-" * 60)
    print("Dear Customer,")
    print()
    print(f"Your verification OTP is: {code}")
    print()
    print("Validity: 5 minutes")
    print("Maximum attempts: 5")
    print("Do not share this code with anyone.")
    print("-" * 60)
    print("Mode: SIMULATION - No actual email sent")
    print("=" * 60 + "\n", flush=True)


# ==========================================
# EMAIL OTP DELIVERY
# ==========================================

def send_otp_email(email, code, purpose):

    demo_mode = os.getenv("DEMO_MODE", "0") == "1"

    if demo_mode:
        simulate_email(email, code, purpose)
        return

    host = os.getenv("SMTP_HOST")
    sender = os.getenv("SMTP_USER")
    password = os.getenv("SMTP_PASSWORD")
    port = int(os.getenv("SMTP_PORT", "587"))

    if not host or not sender or not password:
        raise RuntimeError("SMTP is not configured")

    message = EmailMessage()
    message["Subject"] = "SecureBank Verification Code"
    message["From"] = sender
    message["To"] = email

    message.set_content(
        f"Your SecureBank {purpose.lower()} OTP is: {code}\n"
        "This code expires in 5 minutes.\n"
        "Do not share this code with anyone."
    )

    with smtplib.SMTP(host, port, timeout=15) as smtp:

        smtp.ehlo()

        smtp.starttls(
            context=ssl.create_default_context()
        )

        smtp.ehlo()
        smtp.login(sender, password)
        smtp.send_message(message)


# ==========================================
# SECURE OTP CHALLENGE GENERATION
# ==========================================

def create_challenge(user, purpose, payload=None):

    if purpose not in ("LOGIN", "TRANSFER"):
        raise ValueError("Invalid OTP purpose")

    challenge = generate_token()
    code = generate_otp()

    digest = generate_hmac(
        challenge + ":" + purpose + ":" + code
    )

    encrypted_payload = encrypt_data(
        payload or {},
        "otp:" + challenge
    )

    expires = int(time.time() * 1000) + 300000

    with transaction() as cursor:

        cursor.execute(
            """
            INSERT INTO challenges
            (id, owner, code, purpose, payload,
             expires, attempts, consumed)
            VALUES (%s,%s,%s,%s,%s,%s,0,0)
            """,
            (
                challenge,
                user["id"],
                digest,
                purpose,
                encrypted_payload,
                expires
            )
        )

    try:
        send_otp_email(
            user["email"],
            code,
            purpose
        )

    except Exception:

        with transaction() as cursor:

            cursor.execute(
                "DELETE FROM challenges WHERE id=%s",
                (challenge,)
            )

        raise RuntimeError(
            "OTP delivery failed"
        ) from None

    return challenge


# ==========================================
# SECURE OTP VERIFICATION
# ==========================================

def verify_challenge(
    cursor,
    challenge,
    code,
    purpose,
    owner=None
):

    if not isinstance(code, str):
        return None

    if (
        len(code) != 6
        or not code.isascii()
        or not code.isdigit()
    ):
        return None

    cursor.execute(
        """
        SELECT * FROM challenges
        WHERE id=%s AND purpose=%s
        FOR UPDATE
        """,
        (challenge, purpose)
    )

    row = cursor.fetchone()

    if not row:
        return None

    # Account ownership verification

    if owner is not None and row["owner"] != owner:
        return None

    # OTP replay prevention

    if row["consumed"]:
        return None

    # OTP expiration verification

    if row["expires"] <= int(time.time() * 1000):
        return None

    # Maximum verification attempts

    if row["attempts"] >= 5:
        return None

    cursor.execute(
        """
        UPDATE challenges
        SET attempts=attempts+1
        WHERE id=%s
        """,
        (challenge,)
    )

    # Constant-time HMAC verification

    expected = generate_hmac(
        challenge + ":" + purpose + ":" + code
    )

    if not hmac.compare_digest(
        expected,
        row["code"]
    ):
        return None

    # Decrypt associated transaction payload

    payload = decrypt_data(
        row["payload"],
        "otp:" + challenge
    )

    # Mark OTP as consumed

    cursor.execute(
        """
        UPDATE challenges
        SET consumed=1
        WHERE id=%s
        """,
        (challenge,)
    )

    return {
        "owner": row["owner"],
        "payload": payload
    }