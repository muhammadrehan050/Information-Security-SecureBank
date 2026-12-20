"""Optional synthetic demo accounts; never resets or modifies existing records."""
import os
from backend.database.connection import transaction
from backend.security.crypto import generate_token, generate_hmac, encrypt_data, hash_password
from backend.services.audit import append_audit


def seed():
    if os.getenv("DEMO_MODE") != "1":
        raise RuntimeError("Seeding requires DEMO_MODE=1")
    with transaction() as cursor:
        cursor.execute("SELECT COUNT(*) AS total FROM users")
        if cursor.fetchone()["total"]:
            print("Existing users found; no demo records added.")
            return
        for name, email, role, balance, number in [
            ("Ali Khan", "ali@securebank.test", "CUSTOMER", 15_000_000, "100000000001"),
            ("Sara Ahmed", "sara@securebank.test", "CUSTOMER", 7_500_000, "100000000002"),
            ("Bank Officer", "staff@securebank.test", "BANK_STAFF", None, None),
            ("Security Administrator", "admin@securebank.test", "ADMIN", None, None),
        ]:
            uid = generate_token()
            cursor.execute("INSERT INTO users (id,email,name,`pass`,role) VALUES (%s,%s,%s,%s,%s)",
                           (uid,email,encrypt_data(name,"user:"+uid),hash_password("DemoBank!2026"),role))
            if balance is not None:
                aid = generate_token()
                cursor.execute("INSERT INTO accounts (id,owner,lookup,details,balance) VALUES (%s,%s,%s,%s,%s)",
                               (aid,uid,generate_hmac("account:"+number),encrypt_data(
                                   {"number":number,"type":"SAVINGS","currency":"PKR"},"account:"+aid),balance))
        append_audit(cursor,None,"DEMO_SEEDED")
    print("Synthetic demo users created.")


if __name__ == "__main__":
    seed()
