"""Run ONLY against a disposable fresh MySQL instance, never an existing class database."""
import os
import re
import uuid
from pathlib import Path
import pytest

pytestmark = pytest.mark.skipif(os.getenv("RUN_MYSQL_TESTS") != "1", reason="Disposable MySQL integration server not requested")


def test_full_mysql_workflow(capsys):
    import mysql.connector
    from app import app, limiter
    from backend.database.connection import fetch_one
    from backend.database.seed import seed
    from backend.services.audit import verify_audit

    root = mysql.connector.connect(host="127.0.0.1", port=int(os.getenv("DB_PORT","3306")),
                                   user="root", password=os.environ["TEST_MYSQL_ROOT_PASSWORD"], autocommit=True)
    with root.cursor() as cur:
        cur.execute("CREATE DATABASE IF NOT EXISTS securebank")
        cur.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='securebank'")
        assert cur.fetchone()[0] == 0, "Refusing to test on a non-empty schema"
        for statement in Path("backend/database/schema.sql").read_text().split(";"):
            if statement.strip():
                cur.execute(statement)
        cur.execute("CREATE USER 'securebank_app'@'%' IDENTIFIED BY %s", (os.environ["DB_PASSWORD"],))
        cur.execute("GRANT SELECT, INSERT ON securebank.* TO 'securebank_app'@'%'")
        for table, rights in (("users", "UPDATE"), ("accounts", "UPDATE"), ("sessions", "DELETE"),
                              ("challenges", "UPDATE, DELETE"), ("beneficiaries", "DELETE")):
            cur.execute(f"GRANT {rights} ON securebank.`{table}` TO 'securebank_app'@'%'")
    root.close()
    seed()
    limiter.reset()
    base = "https://127.0.0.1:5000"
    headers = {"Origin":base}
    client=app.test_client()
    def post(path,data,c=client):
        return c.post("/api/"+path,json=data,base_url=base,headers=headers)
    def get(path,c=client):
        return c.get("/api/"+path,base_url=base)
    assert post("login",{"email":"ali@securebank.test","password":"DemoBank!2026"}).status_code==200
    a=get("accounts").json[0]
    assert a["balance"]==15_000_000
    assert get("admin").status_code==403
    b=post("beneficiaries",{"name":"Sara","number":"100000000002"})
    assert b.status_code==201
    assert get("beneficiaries").json[0]["number"]=="100000000002"
    assert post("beneficiaries/remove",{"id":b.json["id"]}).status_code==200
    assert get("beneficiaries").json==[]
    req={"sender":a["id"],"recipient":"100000000002","amount":10_000,"requestId":str(uuid.uuid4()),"note":"test"}
    r=post("transfer",req)
    assert r.status_code==200 and r.json["otpRequired"]
    code=re.findall(r"Your verification OTP is: ([0-9]{6})",capsys.readouterr().out)[-1]
    assert get("accounts").json[0]["balance"]==a["balance"]
    challenge=r.json["challenge"]
    wrong="000000" if code!="000000" else "111111"
    assert post("transfer/verify",{"challenge":challenge,"code":wrong}).status_code==401
    assert post("transfer/verify",{"challenge":challenge,"code":code}).status_code==200
    assert get("accounts").json[0]["balance"]==a["balance"]-10_000
    assert post("transfer/verify",{"challenge":challenge,"code":code}).status_code==401
    assert get("history").json[0]["amount"]==10_000
    assert get("accounts").json[0]["balance"]==a["balance"]-10_000
    assert verify_audit()
    other=app.test_client()
    assert post("login",{"email":"ali@securebank.test","password":"DemoBank!2026"},other).status_code==200
    assert len(get("sessions").json)==2
    assert post("sessions/revoke-others",{}).json["revoked"]==1
    assert get("me",other).status_code==401
    assert fetch_one("SELECT SUM(balance) AS total FROM accounts")["total"]==22_500_000
