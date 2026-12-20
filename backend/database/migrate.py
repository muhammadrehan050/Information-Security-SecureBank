import sqlite3
from pathlib import Path

from backend.database.connection import transaction

SOURCE = Path(".data/bank.sqlite")

TABLES = {
    "users": [
        "id", "email", "name", "pass",
        "role", "otp", "active"
    ],
    "accounts": [
        "id", "owner", "lookup",
        "details", "balance", "active"
    ],
    "transfers": [
        "id", "sender", "receiver",
        "details", "created", "request_id"
    ],
    "audit": [
        "seq", "actor", "action",
        "details", "created", "prev", "digest"
    ]
}


def migrate():
    if not SOURCE.is_file():
        raise FileNotFoundError("SQLite database not found")

    source = sqlite3.connect(
        SOURCE.resolve().as_uri() + "?mode=ro",
        uri=True
    )

    try:
        source.execute("BEGIN")

        with transaction() as cursor:

            for table in TABLES:
                cursor.execute(
                    f"SELECT COUNT(*) AS total FROM `{table}`"
                )

                if cursor.fetchone()["total"] != 0:
                    raise RuntimeError(
                        f"Migration stopped: {table} is not empty"
                    )

            for table, columns in TABLES.items():

                fields = ", ".join(
                    f"`{column}`" for column in columns
                )

                placeholders = ", ".join(
                    ["%s"] * len(columns)
                )

                rows = source.execute(
                    f"SELECT {fields} FROM `{table}`"
                ).fetchall()

                if rows:
                    cursor.executemany(
                        f"INSERT INTO `{table}` "
                        f"({fields}) VALUES ({placeholders})",
                        rows
                    )

                cursor.execute(
                    f"SELECT COUNT(*) AS total FROM `{table}`"
                )

                assert cursor.fetchone()["total"] == len(rows)

                print(f"{table}: {len(rows)} records migrated")

            source_balance = source.execute(
                "SELECT COALESCE(SUM(balance),0) FROM accounts"
            ).fetchone()[0]

            cursor.execute(
                "SELECT COALESCE(SUM(balance),0) AS total FROM accounts"
            )

            target_balance = cursor.fetchone()["total"]

            if source_balance != target_balance:
                raise RuntimeError("Balance verification failed")

        print("SUCCESS: Migration completed")
        print("PASS: Account balances preserved")

    finally:
        source.close()


if __name__ == "__main__":
    migrate()