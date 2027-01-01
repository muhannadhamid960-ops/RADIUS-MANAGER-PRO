from fastapi.testclient import TestClient
from app.main import Base, engine, app

Base.metadata.drop_all(bind=engine)
Base.metadata.create_all(bind=engine)
client = TestClient(app)


def test_subscription_billing_flow():
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["database"] == "connected"

    subscriber = client.post("/api/subscribers", json={
        "username": "ci-user-01", "full_name": "CI Test User", "phone": "000"
    })
    assert subscriber.status_code == 201
    subscriber_id = subscriber.json()["id"]

    plan = client.post("/api/plans", json={
        "name": "CI Plan", "download_mbps": 20, "upload_mbps": 5,
        "validity_days": 30, "price": 25000
    })
    assert plan.status_code == 201
    plan_id = plan.json()["id"]

    subscription = client.post("/api/subscriptions", json={
        "subscriber_id": subscriber_id, "plan_id": plan_id,
        "start_date": "2027-01-01", "end_date": "2027-01-31"
    })
    assert subscription.status_code == 201

    invoices = client.get("/api/invoices").json()
    assert len(invoices) == 1
    invoice = invoices[0]
    assert float(invoice["amount"]) == 25000
    assert invoice["status"] == "unpaid"

    payment = client.post(f"/api/invoices/{invoice['id']}/payments", json={
        "amount": 10000, "method": "cash", "reference": "CI-RECEIPT"
    })
    assert payment.status_code == 201
    updated_invoice = client.get("/api/invoices").json()[0]
    assert float(updated_invoice["paid"]) == 10000
    assert float(updated_invoice["balance"]) == 15000
    assert updated_invoice["status"] == "partial"

    overpayment = client.post(f"/api/invoices/{invoice['id']}/payments", json={
        "amount": 20000, "method": "cash"
    })
    assert overpayment.status_code == 409
