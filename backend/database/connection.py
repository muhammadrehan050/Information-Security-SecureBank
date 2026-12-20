import os
import mysql.connector

from dotenv import load_dotenv
from contextlib import contextmanager

load_dotenv()


def get_connection():
    return mysql.connector.connect(
        host="127.0.0.1",
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "securebank_app"),
        password=os.environ["DB_PASSWORD"],
        database="securebank",
        charset="utf8mb4",
        autocommit=False,
        connection_timeout=10
    )


@contextmanager
def transaction():
    conn = get_connection()
    cursor = conn.cursor(dictionary=True, buffered=True)
    locked = False

    try:
        cursor.execute(
            "SELECT GET_LOCK(%s, %s) AS acquired",
            ("securebank_transaction_lock", 15)
        )

        result = cursor.fetchone()
        locked = result["acquired"] == 1

        if not locked:
            raise RuntimeError("Database lock unavailable")

        yield cursor

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        try:
            if locked:
                cursor.execute(
                    "SELECT RELEASE_LOCK(%s)",
                    ("securebank_transaction_lock",)
                )
                cursor.fetchone()
        finally:
            try:
                cursor.close()
            finally:
                conn.close()


def fetch_one(query, params=()):
    with transaction() as cursor:
        cursor.execute(query, params)
        return cursor.fetchone()


def fetch_all(query, params=()):
    with transaction() as cursor:
        cursor.execute(query, params)
        return cursor.fetchall()


def execute(query, params=()):
    with transaction() as cursor:
        cursor.execute(query, params)
        return cursor.rowcount