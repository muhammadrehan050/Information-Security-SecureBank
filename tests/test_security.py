"""No real database or customer records needed for these tests."""
import os
import pytest

os.environ.setdefault("SECRET_KEY", "test-only-not-for-deployment")
os.environ.setdefault("ENCRYPTION_KEY", "ab" * 32)
os.environ.setdefault("DEMO_MODE", "1")

from app import app, limiter
from backend.security.crypto import encrypt_data, decrypt_data, hash_password, verify_password, generate_hmac
from backend.services.risk import assess_transfer
from backend.services import auth
from backend.routes import bank_routes, experience_routes

BASE = "https://127.0.0.1:5000"


@pytest.fixture
def client():
    limiter.reset()
    return app.test_client()


def test_crypto_context_and_tamper():
    value = encrypt_data({"number": "100000000001"}, "account:one")
    assert "100000000001" not in value
    assert decrypt_data(value, "account:one") == {"number": "100000000001"}
    assert encrypt_data({"number": "100000000001"}, "account:one") != value
    with pytest.raises(ValueError):
        decrypt_data(value, "account:other")
    iv, ciphertext, tag = value.split(":")
    with pytest.raises(ValueError):
        decrypt_data(":".join([iv, ciphertext, ("0" if tag[0] != "0" else "1") + tag[1:]]), "account:one")


def test_bcrypt():
    password = "strong-demo-password"
    digest = hash_password(password)
    assert digest.startswith("$2b$")
    assert verify_password(password, digest)
    assert not verify_password("incorrect", digest)
    assert not verify_password("x" * 73, digest)


def test_risk_rules():
    assert assess_transfer(100, 0, False)["level"] == "LOW"
    r = assess_transfer(5_000_000, 3, True)
    assert r["score"] == 100 and r["level"] == "HIGH" and len(r["reasons"]) == 3


def test_health_and_headers(client, monkeypatch):
    monkeypatch.setattr("app.fetch_one", lambda *a: {"connected": 1})
    r = client.get("/api/health", base_url=BASE)
    assert r.status_code == 200
    assert r.json["database"] == "MySQL"
    assert r.headers["Cache-Control"] == "no-store"
    assert r.headers["X-Frame-Options"] == "DENY"


@pytest.mark.parametrize("headers", [{"Origin":"https://example.invalid"}, {"Sec-Fetch-Site":"cross-site"}])
def test_cross_site(client, headers):
    assert client.post("/api/logout", json={}, base_url=BASE, headers=headers).status_code == 403


def test_wrong_host(client):
    assert client.get("/", base_url="https://evil.invalid").status_code == 403


def test_missing_session(client):
    assert client.get("/api/accounts", base_url=BASE).status_code == 401


def test_customer_cannot_admin(client, monkeypatch):
    monkeypatch.setattr(auth, "current_user", lambda: {"id":"a"*64,"role":"CUSTOMER","session":"b"*64})
    monkeypatch.setattr("backend.services.audit.log_event", lambda *args: None)
    assert client.get("/api/admin", base_url=BASE).status_code == 403


def test_parameter_binding(client, monkeypatch):
    user = {"id":"a"*64,"role":"CUSTOMER","session":"b"*64}
    monkeypatch.setattr(auth, "current_user", lambda: user)
    def get(query, params):
        assert "%s" in query and params == (user["id"],)
        return []
    monkeypatch.setattr(bank_routes, "fetch_all", get)
    assert client.get("/api/accounts", base_url=BASE).json == []


def test_session_response_does_not_leak_hash(client, monkeypatch):
    session = "b"*64
    monkeypatch.setattr(auth,"current_user",lambda: {"id":"a"*64,"role":"CUSTOMER","session":session})
    monkeypatch.setattr(experience_routes,"fetch_all",lambda *args: [{"id":session,"expires":9999999999999}])
    r=client.get("/api/sessions",base_url=BASE)
    assert r.json == [{"current":True,"expires":9999999999999}]
    assert session not in r.get_data(as_text=True)
