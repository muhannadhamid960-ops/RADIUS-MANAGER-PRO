from fastapi.testclient import TestClient
from app.main import Base, engine, app

Base.metadata.drop_all(bind=engine)
Base.metadata.create_all(bind=engine)
client = TestClient(app)


def test_login_required_and_subscription_billing_flow(monkeypatch):
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", _password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET", "ci-secret-key-with-at-least-32-characters-long")

    assert client.get("/api/health").status_code == 200
    assert client.get("/api/subscribers").status_code == 401

    login = client.post("/api/login", json={
        "username": "admin", "password": "Test-Admin-Password-123!"
    })
    assert login.status_code == 200
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}

    subscriber = client.post("/api/subscribers", headers=headers, json={
        "username": "ci-user-01", "full_name": "CI Test User", "phone": "000"
    })
    assert subscriber.status_code == 201
    subscriber_id = subscriber.json()["id"]

    plan = client.post("/api/plans", headers=headers, json={
        "name": "CI Plan", "download_mbps": 20, "upload_mbps": 5,
        "validity_days": 30, "price": 25000
    })
    assert plan.status_code == 201
    plan_id = plan.json()["id"]

    subscription = client.post("/api/subscriptions", headers=headers, json={
        "subscriber_id": subscriber_id, "plan_id": plan_id,
        "start_date": "2027-01-01", "end_date": "2027-01-31"
    })
    assert subscription.status_code == 201

    invoices = client.get("/api/invoices", headers=headers).json()
    assert len(invoices) == 1
    invoice = invoices[0]
    assert float(invoice["amount"]) == 25000
    assert invoice["status"] == "unpaid"

    payment = client.post(f"/api/invoices/{invoice['id']}/payments", headers=headers, json={
        "amount": 10000, "method": "cash", "reference": "CI-RECEIPT"
    })
    assert payment.status_code == 201
    updated_invoice = client.get("/api/invoices", headers=headers).json()[0]
    assert float(updated_invoice["paid"]) == 10000
    assert float(updated_invoice["balance"]) == 15000
    assert updated_invoice["status"] == "partial"

    overpayment = client.post(f"/api/invoices/{invoice['id']}/payments", headers=headers, json={
        "amount": 20000, "method": "cash"
    })
    assert overpayment.status_code == 409
