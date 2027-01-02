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
    assert client.get("/api/routers").status_code == 401
    assert client.post("/api/routers",json={
        "name":"Unauthenticated Router","address":"unauthorized-router.example.test",
        "port":443,"username":"rmp-api","password":"Router-Secret-123!"
    }).status_code == 401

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

    import app.main as api
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import StaticPool
    from cryptography.fernet import Fernet
    radius_test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(text("CREATE TABLE radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(text("CREATE TABLE radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(text("CREATE TABLE nas (id INTEGER PRIMARY KEY AUTOINCREMENT, nasname TEXT, shortname TEXT, type TEXT, secret TEXT, description TEXT)"))
        conn.execute(text("CREATE TABLE radacct (radacctid INTEGER PRIMARY KEY, username TEXT, nasipaddress TEXT, framedipaddress TEXT, acctstarttime TEXT, acctupdatetime TEXT, acctsessiontime INTEGER, acctinputoctets INTEGER, acctoutputoctets INTEGER, callingstationid TEXT, acctstoptime TEXT)"))
    api.radius_engine = radius_test_engine
    monkeypatch.setenv("RADIUS_FERNET_KEY", Fernet.generate_key().decode())

    router = client.post("/api/routers", headers=headers, json={
        "name": "CI Router", "address": "router.example.test", "port": 443,
        "username": "rmp-api", "password": "Router-Secret-123!"
    })
    assert router.status_code == 201
    listed_routers = client.get("/api/routers", headers=headers).json()
    assert listed_routers[0]["address"] == "router.example.test"
    assert "encrypted_password" not in listed_routers[0]
    stored_router = api.SessionLocal().query(api.MikrotikRouter).filter_by(id=router.json()["id"]).first()
    assert stored_router.encrypted_password != "Router-Secret-123!"

    vpn = client.post("/api/vpn/profiles", headers=headers, json={
        "router_id": router.json()["id"], "name": "CI WireGuard",
        "protocol": "wireguard", "endpoint": "vpn.example.test",
        "endpoint_port": 51820, "interface_address": "10.200.0.2/24",
        "allowed_addresses": "10.200.0.0/24"
    })
    assert vpn.status_code == 201
    assert client.get("/api/vpn/profiles", headers=headers).json()[0]["protocol"] == "wireguard"
    assert client.get(f"/api/vpn/profiles/{vpn.json()['id']}/routeros-script", headers=headers).status_code == 422
    server_config = client.get(f"/api/vpn/profiles/{vpn.json()['id']}/server-config", headers=headers)
    assert server_config.status_code == 200
    assert "/etc/wireguard/wg0.conf" in server_config.json()["files"]
    assert "PrivateKey =" in server_config.json()["files"]["/etc/wireguard/wg0.conf"]
    assert "MIKROTIK_CLIENT_PUBLIC_KEY" not in server_config.json()["files"]["/etc/wireguard/wg0.conf"]
    assert "PublicKey =" in server_config.json()["files"]["/etc/wireguard/wg0.conf"]
    generated = client.get(f"/api/vpn/profiles/{vpn.json()['id']}/routeros-script", headers=headers)
    assert generated.status_code == 200
    assert "/interface wireguard peers add" in generated.json()["script"]
    assert "public-key=" in generated.json()["script"]
    assert "private-key=" in generated.json()["script"]
    for protocol, port, extra, expected_file in [
        ("l2tp", 1701, {"username":"branch-l2tp","password":"L2TP-Client-Password-123!","ipsec_secret":"L2TP-IPsec-Secret-123!"}, "/etc/ipsec.conf"),
        ("sstp", 443, {"username":"branch-sstp","password":"SSTP-Client-Password-123!"}, "/etc/accel-ppp.conf"),
    ]:
        payload = {"router_id":router.json()["id"],"name":"CI "+protocol.upper(),
                   "protocol":protocol,"endpoint":"vpn.example.test","endpoint_port":port,**extra}
        profile = client.post("/api/vpn/profiles",headers=headers,json=payload)
        assert profile.status_code == 201
        server = client.get(f"/api/vpn/profiles/{profile.json()['id']}/server-config",headers=headers)
        assert server.status_code == 200
        assert expected_file in server.json()["files"]
        client_script = client.get(f"/api/vpn/profiles/{profile.json()['id']}/routeros-script",headers=headers)
        assert client_script.status_code == 200
        assert ("l2tp-client" if protocol=="l2tp" else "sstp-client") in client_script.json()["script"]
    assert client.delete(f"/api/vpn/profiles/{vpn.json()['id']}", headers=headers).status_code == 200

    nas = client.post("/api/nas", headers=headers, json={
        "ip_address": "192.0.2.10", "shortname": "edge01",
        "secret": "test-shared-secret-123"
    })
    assert nas.status_code == 201
    assert client.get("/api/nas", headers=headers).json()[0]["nasname"] == "192.0.2.10"

    credentials = client.post(f"/api/subscribers/{subscriber_id}/credentials", headers=headers, json={
        "password": "Subscriber-Secret-123!"
    })
    assert credentials.status_code == 200
    with radius_test_engine.connect() as conn:
        check = conn.execute(text("SELECT attribute,value FROM radcheck WHERE username='ci-user-01'")).all()
        reply = conn.execute(text("SELECT value FROM radreply WHERE username='ci-user-01' AND attribute='Mikrotik-Rate-Limit'")).scalar_one()
    assert ("Cleartext-Password", "Subscriber-Secret-123!") in check
    assert ("Expiration", "Feb 01 2027 00:00:00") in check
    assert reply == "5M/20M"

    toggled_plan = client.patch(f"/api/plans/{plan_id}/toggle", headers=headers)
    assert toggled_plan.status_code == 200
    with radius_test_engine.connect() as conn:
        plan_reject = conn.execute(text("SELECT value FROM radcheck WHERE username='ci-user-01' AND attribute='Auth-Type'")).scalar_one()
    assert plan_reject == "Reject"
    client.patch(f"/api/plans/{plan_id}/toggle", headers=headers)
    with radius_test_engine.connect() as conn:
        active_rate = conn.execute(text("SELECT value FROM radreply WHERE username='ci-user-01' AND attribute='Mikrotik-Rate-Limit'")).scalar_one()
    assert active_rate == "5M/20M"

    with radius_test_engine.begin() as conn:
        conn.execute(text("INSERT INTO radacct (radacctid,username,nasipaddress,framedipaddress,acctstarttime,acctupdatetime,acctsessiontime,acctinputoctets,acctoutputoctets,callingstationid,acctstoptime) VALUES (1,'ci-user-01','192.0.2.10','10.0.0.5','2027-01-01 10:00:00',NULL,60,1024,2048,'AA:BB:CC:DD:EE:FF',NULL)"))
    sessions = client.get("/api/radius/sessions", headers=headers).json()
    assert len(sessions) == 1 and sessions[0]["username"] == "ci-user-01"
    assert sessions[0]["subscriber_id"] == subscriber_id
    assert sessions[0]["full_name"] == "CI Test User"
    assert sessions[0]["download_bytes"] == 2048
    assert sessions[0]["upload_bytes"] == 1024
    assert sessions[0]["session_seconds"] == 60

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

    cancelled = client.patch(f"/api/subscriptions/{subscription.json()['id']}/cancel", headers=headers)
    assert cancelled.status_code == 200
    with radius_test_engine.connect() as conn:
        reject = conn.execute(text("SELECT value FROM radcheck WHERE username='ci-user-01' AND attribute='Auth-Type'")).scalar_one()
    assert reject == "Reject"

def test_staff_roles_and_audit(monkeypatch):
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", _password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET", "ci-secret-key-with-at-least-32-characters-long")
    admin_login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    assert admin_login.status_code==200
    admin_headers={"Authorization":"Bearer "+admin_login.json()["access_token"]}
    created=client.post("/api/staff",headers=admin_headers,json={
        "username":"finance01","full_name":"Finance Operator",
        "password":"Finance-Staff-Password-123!","role":"finance"
    })
    assert created.status_code==201
    assert created.json()["role"]=="finance"
    assert "password_hash" not in created.json()
    staff_login=client.post("/api/login",json={
        "username":"finance01","password":"Finance-Staff-Password-123!"
    })
    assert staff_login.status_code==200
    staff_headers={"Authorization":"Bearer "+staff_login.json()["access_token"]}
    assert client.get("/api/subscribers",headers=staff_headers).status_code==200
    assert client.post("/api/subscribers",headers=staff_headers,json={
        "username":"blocked-user","full_name":"Blocked User","phone":""
    }).status_code==403
    assert client.get("/api/staff",headers=staff_headers).status_code==403
    assert client.get("/api/reports/financial",headers=staff_headers).status_code==200
    assert client.get("/api/invoices",headers=staff_headers).status_code==200
    audit=client.get("/api/audit",headers=admin_headers)
    assert audit.status_code==200
    assert any(row["action"]=="staff.created" and row["target"]=="finance01" for row in audit.json())

    # Admin can reset a staff password without exposing the password hash or value.
    staff_id=created.json()["id"]
    reset=client.patch(f"/api/staff/{staff_id}/password",headers=admin_headers,json={"password":"New-Finance-Password-456!"})
    assert reset.status_code==200
    assert reset.json()["success"] is True
    assert client.post("/api/login",json={"username":"finance01","password":"Finance-Staff-Password-123!"}).status_code==401
    refreshed_login=client.post("/api/login",json={"username":"finance01","password":"New-Finance-Password-456!"})
    assert refreshed_login.status_code==200
    assert any(row["action"]=="staff.password_reset" and row["target"]=="finance01" for row in client.get("/api/audit",headers=admin_headers).json())

    # Deactivation must invalidate an already-issued access token immediately.
    assert client.patch(f"/api/staff/{staff_id}/toggle",headers=admin_headers).status_code==200
    assert client.get("/api/subscribers",headers=staff_headers).status_code==401

def test_financial_report_totals(monkeypatch):
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    response=client.get("/api/reports/financial?start_date=2027-01-01&end_date=2027-01-31",headers=headers)
    assert response.status_code==200
    data=response.json()
    assert float(data["collected"])==10000
    assert data["payment_count"]==1
    assert float(data["invoiced"])==25000
    assert float(data["outstanding"])==15000
    assert data["by_method"][0]["method"]=="cash"
    assert client.get("/api/reports/financial?start_date=2027-02-01&end_date=2027-01-01",headers=headers).status_code==422
    # Create an isolated active subscription because earlier tests also verify cancellation.
    subscriber=client.post("/api/subscribers",headers=headers,json={
        "username":"renew-user-01","full_name":"Renewal Test User","phone":"000"
    })
    assert subscriber.status_code==201
    plan=client.post("/api/plans",headers=headers,json={
        "name":"Renewal Test Plan","download_mbps":20,"upload_mbps":5,
        "validity_days":30,"price":25000
    })
    assert plan.status_code==201
    original=client.post("/api/subscriptions",headers=headers,json={
        "subscriber_id":subscriber.json()["id"],"plan_id":plan.json()["id"],
        "start_date":"2027-01-01","end_date":"2027-01-31"
    })
    assert original.status_code==201
    renewed=client.post(f"/api/subscriptions/{original.json()['id']}/renew",headers=headers)
    assert renewed.status_code==201
    assert renewed.json()["start_date"]=="2027-02-01"
    assert renewed.json()["end_date"]=="2027-03-02"
    assert renewed.json()["id"]!=original.json()["id"]
    duplicate_renewal=client.post(f"/api/subscriptions/{original.json()['id']}/renew",headers=headers)
    assert duplicate_renewal.status_code==409
    invoices=client.get("/api/invoices",headers=headers).json()
    assert any(x["subscription_id"]==renewed.json()["id"] for x in invoices)
    audit=client.get("/api/audit",headers=headers).json()
    assert any(x["action"]=="subscription.renewed" and x["target"]==str(subscriber.json()["id"]) for x in audit)


def test_expenses_cashbox_and_financial_net(monkeypatch):
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    expense=client.post("/api/expenses",headers=headers,json={
        "category":"صيانة الشبكة","description":"استبدال كابل","amount":12500,
        "method":"cash","reference":"EXP-CI-01","expense_date":"2027-01-15"
    })
    assert expense.status_code==201
    assert expense.json()["created_by"]=="admin"
    listed=client.get("/api/expenses",headers=headers)
    assert listed.status_code==200 and listed.json()[0]["id"]==expense.json()["id"]
    report=client.get("/api/reports/financial?start_date=2027-01-01&end_date=2027-01-31",headers=headers)
    assert report.status_code==200
    data=report.json()
    assert float(data["expenses"])==12500
    assert data["expense_count"]==1
    assert float(data["net_collected"])==float(data["collected"])-12500
    assert any(x["action"]=="expense.created" for x in client.get("/api/audit",headers=headers).json())
    invalid=client.post("/api/expenses",headers=headers,json={
        "category":"x","amount":0,"expense_date":"2027-01-15"
    })
    assert invalid.status_code==422

def test_debts_receipts_and_daily_cash_closing(monkeypatch):
    from datetime import date
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    today=date.today().isoformat()
    subscriber=client.post("/api/subscribers",headers=headers,json={
        "username":"cash-close-ci","full_name":"Cash Closing Test","phone":"07700000000"
    })
    assert subscriber.status_code==201
    plan=client.post("/api/plans",headers=headers,json={
        "name":"Cash Closing CI Plan","download_mbps":10,"upload_mbps":2,
        "validity_days":30,"price":30000
    })
    assert plan.status_code==201
    subscription=client.post("/api/subscriptions",headers=headers,json={
        "subscriber_id":subscriber.json()["id"],"plan_id":plan.json()["id"],
        "start_date":today,"end_date":today
    })
    assert subscription.status_code==201
    invoices=client.get("/api/invoices",headers=headers).json()
    invoice=next(x for x in invoices if x["subscription_id"]==subscription.json()["id"])
    payment=client.post(f"/api/invoices/{invoice['id']}/payments",headers=headers,json={
        "amount":10000,"method":"cash","reference":"CASH-CLOSE-CI"
    })
    assert payment.status_code==201
    receipt_id=payment.json()["receipt_id"]
    receipt=client.get(f"/api/receipts/{receipt_id}",headers=headers)
    assert receipt.status_code==200
    assert receipt.json()["receipt_number"]==payment.json()["receipt_number"]
    assert receipt.json()["subscriber_name"]=="Cash Closing Test"
    debts=client.get("/api/debts",headers=headers)
    assert debts.status_code==200
    debt=next(x for x in debts.json() if x["invoice_id"]==invoice["id"])
    assert float(debt["balance"])==20000
    preview=client.get(f"/api/cashbox/preview?closing_date={today}",headers=headers)
    assert preview.status_code==200
    assert float(preview.json()["cash_received"])>=10000
    expected=float(preview.json()["expected_cash"])
    closed=client.post("/api/cashbox/close",headers=headers,json={
        "closing_date":today,"counted_cash":expected,"note":"CI daily close"
    })
    assert closed.status_code==201
    assert float(closed.json()["difference"])==0
    duplicate=client.post("/api/cashbox/close",headers=headers,json={
        "closing_date":today,"counted_cash":expected
    })
    assert duplicate.status_code==409
    blocked_payment=client.post(f"/api/invoices/{invoice['id']}/payments",headers=headers,json={
        "amount":1000,"method":"cash"
    })
    assert blocked_payment.status_code==409
    blocked_expense=client.post("/api/expenses",headers=headers,json={
        "category":"اختبار","amount":100,"method":"cash","expense_date":today
    })
    assert blocked_expense.status_code==409
    audit=client.get("/api/audit",headers=headers).json()
    assert any(x["action"]=="payment.received" and x["target"]==str(payment.json()["id"]) for x in audit)
    assert any(x["action"]=="cashbox.closed" and x["target"]==today for x in audit)

def test_automatic_notifications_and_role_scoping(monkeypatch):
    from datetime import date, timedelta
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    today=date.today()
    subscriber=client.post("/api/subscribers",headers=headers,json={
        "username":"notify-ci-user","full_name":"Notification Test","phone":"07700000001"
    })
    assert subscriber.status_code==201
    plan=client.post("/api/plans",headers=headers,json={
        "name":"Notification CI Plan","download_mbps":8,"upload_mbps":2,
        "validity_days":30,"price":25000
    })
    assert plan.status_code==201
    subscription=client.post("/api/subscriptions",headers=headers,json={
        "subscriber_id":subscriber.json()["id"],"plan_id":plan.json()["id"],
        "start_date":(today-timedelta(days=1)).isoformat(),
        "end_date":(today+timedelta(days=3)).isoformat()
    })
    assert subscription.status_code==201
    first=client.get("/api/notifications",headers=headers)
    assert first.status_code==200
    kinds=[x["type"] for x in first.json()]
    assert "subscription_expiring" in kinds
    assert "payment_overdue" in kinds
    second=client.get("/api/notifications",headers=headers)
    assert second.status_code==200
    assert len(second.json())==len(first.json())
    alert=next(x for x in second.json() if x["type"]=="subscription_expiring")
    marked=client.patch(f"/api/notifications/{alert['id']}/read",headers=headers)
    assert marked.status_code==200 and marked.json()["read"] is True

def test_subscriber_portal_auth_account_and_renewal_request(monkeypatch):
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    admin=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+admin.json()["access_token"]}
    subscriber=client.post("/api/subscribers",headers=headers,json={"username":"portal-ci-user","full_name":"Portal CI User","phone":"07700000000"})
    assert subscriber.status_code==201
    sid=subscriber.json()["id"]
    plan=client.post("/api/plans",headers=headers,json={"name":"Portal CI Plan","download_mbps":10,"upload_mbps":2,"validity_days":30,"price":30000})
    assert plan.status_code==201
    sub=client.post("/api/subscriptions",headers=headers,json={"subscriber_id":sid,"plan_id":plan.json()["id"],"start_date":"2027-01-01","end_date":"2027-01-31"})
    assert sub.status_code==201
    access=client.post(f"/api/subscribers/{sid}/portal-access",headers=headers,json={"password":"Portal-Strong-Password-123!"})
    assert access.status_code==200 and access.json()["portal_enabled"] is True
    login=client.post("/api/portal/login",json={"username":"portal-ci-user","password":"Portal-Strong-Password-123!"})
    assert login.status_code==200
    portal_headers={"Authorization":"Bearer "+login.json()["access_token"]}
    account=client.get("/api/portal/account",headers=portal_headers)
    assert account.status_code==200 and account.json()["subscriber"]["username"]=="portal-ci-user"
    assert account.json()["subscriptions"][0]["plan"]=="Portal CI Plan"
    assert client.get("/api/subscribers",headers=portal_headers).status_code==403
    renewal=client.post("/api/portal/renewal-requests",headers=portal_headers,json={"note":"أرغب بالتجديد"})
    assert renewal.status_code==201
    duplicate=client.post("/api/portal/renewal-requests",headers=portal_headers,json={})
    assert duplicate.status_code==409
    listed=client.get("/api/portal/renewal-requests",headers=headers)
    assert listed.status_code==200 and listed.json()[0]["username"]=="portal-ci-user"
    reviewed=client.patch(f"/api/portal/renewal-requests/{renewal.json()['id']}",headers=headers,json={"status":"approved"})
    assert reviewed.status_code==200 and reviewed.json()["status"]=="approved"

def test_portal_radius_usage_is_scoped_to_authenticated_subscriber(monkeypatch):
    import app.main as api
    from app.security import _password_hash
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import StaticPool
    from datetime import date, datetime
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    admin=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+admin.json()["access_token"]}
    created=client.post("/api/subscribers",headers=headers,json={"username":"usage-owner","full_name":"Usage Owner","phone":"07700000001"})
    assert created.status_code==201
    sid=created.json()["id"]
    assert client.post(f"/api/subscribers/{sid}/portal-access",headers=headers,json={"password":"Usage-Portal-Password-123!"}).status_code==200
    other=client.post("/api/subscribers",headers=headers,json={"username":"usage-other","full_name":"Other User","phone":"07700000002"})
    assert other.status_code==201
    radius_test_engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(text("CREATE TABLE radacct (radacctid INTEGER PRIMARY KEY, username TEXT, nasipaddress TEXT, framedipaddress TEXT, acctstarttime TEXT, acctupdatetime TEXT, acctsessiontime INTEGER, acctinputoctets INTEGER, acctoutputoctets INTEGER, callingstationid TEXT, acctstoptime TEXT)"))
        now=datetime.now().replace(microsecond=0).isoformat(sep=" ")
        month_start=date.today().replace(day=1).isoformat()
        conn.execute(text("INSERT INTO radacct VALUES (1,'usage-owner','10.0.0.1','192.168.88.2',:started,:updated,3600,1500,3000,'AA:BB:CC:DD:EE:FF',NULL)"),{"started":now,"updated":now})
        conn.execute(text("INSERT INTO radacct VALUES (2,'usage-other','10.0.0.2','192.168.88.3',:started,:updated,7200,9000,12000,'11:22:33:44:55:66',NULL)"),{"started":now,"updated":now})
    api.radius_engine=radius_test_engine
    login=client.post("/api/portal/login",json={"username":"usage-owner","password":"Usage-Portal-Password-123!"})
    assert login.status_code==200
    portal_headers={"Authorization":"Bearer "+login.json()["access_token"]}
    account=client.get("/api/portal/account",headers=portal_headers)
    assert account.status_code==200
    usage=account.json()["usage"]
    assert usage["status"]=="connected"
    assert usage["download_bytes"]==3000
    assert usage["upload_bytes"]==1500
    assert len(usage["active_sessions"])==1
    assert usage["active_sessions"][0]["nas_ip"]=="10.0.0.1"
    assert usage["active_sessions"][0]["session_id"]==1
    assert usage["active_sessions"][0]["download_bytes"]==3000
    assert usage["active_sessions"][0]["upload_bytes"]==1500
    assert client.get("/api/radius/sessions",headers=portal_headers).status_code==403


def test_radius_sync_failure_is_reported_after_local_state_change(monkeypatch):
    import app.main as api
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    created=client.post("/api/subscribers",headers=headers,json={
        "username":"radius-failure-ci","full_name":"RADIUS Failure Test","phone":"07700000003"
    })
    assert created.status_code==201
    sid=created.json()["id"]
    db=api.SessionLocal()
    try:
        db.add(api.SubscriberCredential(subscriber_id=sid,encrypted_password="invalid-fernet-payload"))
        db.commit()
    finally:
        db.close()
    monkeypatch.setattr(api,"radius_engine",None)
    response=client.patch(f"/api/subscribers/{sid}/toggle",headers=headers)
    assert response.status_code==503
    assert "FreeRADIUS" in response.json()["detail"]
    db=api.SessionLocal()
    try:
        assert db.get(api.Subscriber,sid).active is False
    finally:
        db.close()


def test_staff_login_is_throttled_after_five_failed_attempts(monkeypatch):
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    for _ in range(5):
        response=client.post("/api/login",json={
            "username":"missing-throttle-user","password":"Wrong-Password-123!"
        })
        assert response.status_code==401
    blocked=client.post("/api/login",json={
        "username":"missing-throttle-user","password":"Wrong-Password-123!"
    })
    assert blocked.status_code==429
    assert blocked.headers.get("retry-after")=="900"
    # A successful login clears the failed attempts for its own IP/username key.
    good=client.post("/api/login",json={
        "username":"admin","password":"Test-Admin-Password-123!"
    })
    assert good.status_code==200


def test_subscriber_portal_login_is_throttled(monkeypatch):
    import app.main as api
    from app.security import _password_hash
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    db=api.SessionLocal()
    try:
        subscriber=api.Subscriber(username="portal-throttle-user",full_name="Portal Throttle",phone="",active=True)
        db.add(subscriber)
        db.flush()
        db.add(api.PortalAccessCredential(subscriber_id=subscriber.id,password_hash=_password_hash.hash("Portal-Password-123!")))
        db.commit()
    finally:
        db.close()
    for _ in range(5):
        response=client.post("/api/portal/login",json={
            "username":"portal-throttle-user","password":"Wrong-Password-123!"
        })
        assert response.status_code==401
    blocked=client.post("/api/portal/login",json={
        "username":"portal-throttle-user","password":"Wrong-Password-123!"
    })
    assert blocked.status_code==429


def test_samm_style_vpn_client_registry_and_encrypted_secrets(monkeypatch):
    from app.security import _password_hash
    from cryptography.fernet import Fernet
    import app.main as api
    from sqlalchemy.pool import StaticPool
    radius_test_engine=api.create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(api.text("CREATE TABLE radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(api.text("CREATE TABLE radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(api.text("CREATE TABLE nas (id INTEGER PRIMARY KEY AUTOINCREMENT, nasname TEXT UNIQUE, shortname TEXT, type TEXT, secret TEXT, description TEXT)"))
        conn.execute(api.text("""CREATE TABLE radacct (
            radacctid INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, nasipaddress TEXT,
            framedipaddress TEXT, acctstarttime DATETIME, acctupdatetime DATETIME,
            acctstoptime DATETIME, acctsessiontime INTEGER, acctinputoctets BIGINT,
            acctoutputoctets BIGINT, acctinputgigawords INTEGER, acctoutputgigawords INTEGER
        )"""))
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    monkeypatch.setattr(api,"_vpn_radius_restart",lambda:True)

    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", _password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET", "ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY", Fernet.generate_key().decode())
    login = client.post("/api/login", json={
        "username": "admin", "password": "Test-Admin-Password-123!"
    })
    assert login.status_code == 200
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}

    router = client.post("/api/routers", headers=headers, json={
        "name": "VPN Client Router", "address": "vpn-client-router.example.test",
        "port": 443, "username": "rmp-api", "password": "Router-Secret-123!"
    })
    assert router.status_code == 201

    wg_settings=client.put("/api/vpn/server-settings/wireguard",headers=headers,json={
        "protocol":"wireguard","endpoint":"vpn.example.test","listen_port":51820,
        "server_interface":"10.200.0.1/24","client_pool":"10.200.0.0/24",
        "dns_servers":"1.1.1.1","mtu":1420
    })
    assert wg_settings.status_code==200
    wg_payload={
        "router_id":router.json()["id"],"name":"Branch WireGuard","protocol":"wireguard",
        "client_type":"monitor_only","tunnel_ip":"10.200.0.10","endpoint":"vpn.example.test",
        "endpoint_port":51820,"server_public_key":wg_settings.json()["public_key"]
    }
    wg_created=client.post("/api/vpn/clients",headers=headers,json=wg_payload)
    assert wg_created.status_code==201
    wg_list=client.get("/api/vpn/clients?protocol=wireguard",headers=headers)
    assert wg_list.status_code==200
    assert 30001 <= wg_list.json()[0]["remote_winbox_port"] <= 40000
    assert wg_list.json()[0]["remote_winbox_enabled"] is True
    assert wg_list.json()[0]["remote_winbox_active"] is False
    old_wg_server_key=wg_settings.json()["public_key"]
    wg_rotated=client.post("/api/vpn/server-settings/wireguard/regenerate-keys",headers=headers)
    assert wg_rotated.status_code==200
    assert wg_rotated.json()["public_key"]!=old_wg_server_key
    wg_script=client.get(f"/api/vpn/clients/{wg_created.json()['id']}/routeros-script",headers=headers)
    assert wg_script.status_code==200
    assert wg_rotated.json()["public_key"] in wg_script.json()["routeros_script"]
    assert old_wg_server_key not in wg_script.json()["routeros_script"]
    assert "/ip service set winbox address=" in wg_script.json()["routeros_script"]
    assert "RMP-DENY-WAN-MGMT" in wg_script.json()["routeros_script"]

    l2tp_settings=client.put("/api/vpn/server-settings/l2tp",headers=headers,json={
        "protocol":"l2tp","endpoint":"vpn.example.test","listen_port":1701,
        "server_interface":"10.201.0.1/24","client_pool":"10.201.0.0/24",
        "dns_servers":"1.1.1.1","mtu":1400,"shared_secret":"Long-IPsec-Secret-123!"
    })
    assert l2tp_settings.status_code==200

    l2tp_router=client.post("/api/routers",headers=headers,json={
        "name":"VPN L2TP Router","address":"vpn-l2tp-router.example.test",
        "port":443,"username":"rmp-api","password":"Router-Secret-456!"
    })
    assert l2tp_router.status_code==201
    payload = {
        "router_id": l2tp_router.json()["id"], "name": "Branch L2TP",
        "protocol": "l2tp", "client_type": "managed_nas",
        "tunnel_ip": "10.201.0.10", "endpoint": "vpn.example.test",
        "endpoint_port": 1701, "username": "branch-l2tp",
        "password": "Long-VPN-Password-123!",
        "ipsec_secret": "Long-IPsec-Secret-123!"
    }
    created = client.post("/api/vpn/clients", headers=headers, json=payload)
    assert created.status_code == 201
    assert created.json()["client_type"] == "managed_nas"
    listed = client.get("/api/vpn/clients?protocol=l2tp", headers=headers)
    assert listed.status_code == 200
    assert listed.json()[0]["tunnel_ip"] == "10.201.0.10"
    assert "encrypted_credentials" not in listed.text

    script = client.get(
        f"/api/vpn/clients/{created.json()['id']}/routeros-script",
        headers=headers
    )
    assert script.status_code == 200
    assert "l2tp-client" in script.json()["routeros_script"]
    assert "Long-VPN-Password-123!" in script.json()["routeros_script"]
    assert "radius add address=" in script.json()["routeros_script"]
    assert "/radius incoming set accept=yes port=3799" in script.json()["routeros_script"]
    assert script.json()["radius_enabled"] is True

    subscriber_db=api.SessionLocal()
    try:
        subscriber_db.add(api.Subscriber(username="vpn-live-subscriber",full_name="VPN Live Subscriber",phone="07700000000",active=True))
        subscriber_db.commit()
    finally:
        subscriber_db.close()
    with radius_test_engine.begin() as conn:
        conn.execute(api.text("""INSERT INTO radacct
            (username,nasipaddress,framedipaddress,acctstarttime,acctupdatetime,acctstoptime,
             acctsessiontime,acctinputoctets,acctoutputoctets,acctinputgigawords,acctoutputgigawords)
            VALUES (:username,:nas,:framed,:started,:updated,NULL,120,123,456,1,2)"""),{
                "username":"vpn-live-subscriber","nas":"10.201.0.10","framed":"100.64.0.20",
                "started":api.datetime.now(api.timezone.utc),"updated":api.datetime.now(api.timezone.utc)
            })
    live=client.get("/api/vpn/clients/live-status?protocol=l2tp",headers=headers)
    assert live.status_code==200
    live_client=next(item for item in live.json()["items"] if item["id"]==created.json()["id"])
    assert live_client["tunnel_state"]=="online"
    assert live_client["active_sessions"]==1
    assert live_client["rx_bytes"]==(1<<32)+123
    assert live_client["tx_bytes"]==(2<<32)+456
    assert live_client["sessions"][0]["full_name"]=="VPN Live Subscriber"

    class BrokenRadiusEngine:
        def connect(self):
            raise RuntimeError("simulated RADIUS database outage")
    monkeypatch.setattr(api,"radius_engine",BrokenRadiusEngine())
    unavailable=client.get("/api/vpn/clients/live-status?protocol=l2tp",headers=headers)
    assert unavailable.status_code==200
    unavailable_client=next(item for item in unavailable.json()["items"] if item["id"]==created.json()["id"])
    assert unavailable_client["tunnel_state"]=="unknown"
    assert unavailable.json()["radius_available"] is False
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)

    with radius_test_engine.connect() as conn:
        assert conn.execute(api.text("SELECT COUNT(*) FROM radcheck WHERE username='branch-l2tp'")).scalar()==1
        assert conn.execute(api.text("SELECT value FROM radreply WHERE username='branch-l2tp' AND attribute='Framed-IP-Address'")).scalar()=="10.201.0.10"
        assert conn.execute(api.text("SELECT COUNT(*) FROM nas WHERE nasname='10.201.0.10'")).scalar()==1

    duplicate = client.post("/api/vpn/clients", headers=headers, json=payload)
    assert duplicate.status_code == 409

    sstp_settings=client.put("/api/vpn/server-settings/sstp",headers=headers,json={
        "protocol":"sstp","endpoint":"vpn.example.test","listen_port":443,
        "server_interface":"10.202.0.1/24","client_pool":"10.202.0.0/24",
        "dns_servers":"9.9.9.9","mtu":1400,"domain":"vpn.example.test",
        "certificate_path":"/etc/letsencrypt/live/vpn.example.test/fullchain.pem",
        "certificate_key_path":"/etc/letsencrypt/live/vpn.example.test/privkey.pem"
    })
    assert sstp_settings.status_code==200

    sstp_router=client.post("/api/routers",headers=headers,json={
        "name":"VPN SSTP Router","address":"vpn-sstp-router.example.test",
        "port":443,"username":"rmp-api","password":"Router-Secret-789!"
    })
    assert sstp_router.status_code==201
    monitor_payload = {
        **payload, "router_id":sstp_router.json()["id"], "name": "Monitor SSTP", "protocol": "sstp",
        "client_type": "monitor_only", "tunnel_ip": "10.202.0.10",
        "endpoint_port": 443, "username": "monitor-sstp",
        "password": "Long-SSTP-Password-123!", "ipsec_secret": ""
    }
    monitor = client.post("/api/vpn/clients", headers=headers, json=monitor_payload)
    assert monitor.status_code == 201
    assert monitor.json()["client_type"] == "monitor_only"
    deleted=client.delete(f"/api/vpn/clients/{created.json()['id']}",headers=headers)
    assert deleted.status_code==200
    with radius_test_engine.connect() as conn:
        assert conn.execute(api.text("SELECT COUNT(*) FROM radcheck WHERE username='branch-l2tp'")).scalar()==0
        assert conn.execute(api.text("SELECT COUNT(*) FROM radreply WHERE username='branch-l2tp'")).scalar()==0
        assert conn.execute(api.text("SELECT COUNT(*) FROM nas WHERE nasname='10.201.0.10'")).scalar()==0
    deleted_wg=client.delete(f"/api/vpn/clients/{wg_created.json()['id']}",headers=headers)
    assert deleted_wg.status_code==200



def test_vpn_server_settings_are_saved_per_protocol_and_secrets_encrypted(monkeypatch):
    from app.security import _password_hash
    from cryptography.fernet import Fernet, InvalidToken
    import app.main as api

    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", _password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET", "ci-secret-key-with-at-least-32-characters-long")
    fernet_key=Fernet.generate_key().decode()
    monkeypatch.setenv("RADIUS_FERNET_KEY",fernet_key)
    with api.SessionLocal() as cleanup_db:
        cleanup_db.query(api.VPNClient).filter_by(protocol="wireguard").delete(synchronize_session=False)
        cleanup_db.query(api.VPNServerSetting).filter_by(protocol="wireguard").delete(synchronize_session=False)
        for router_record in cleanup_db.query(api.MikrotikRouter).filter_by(vpn_protocol="wireguard").all():
            router_record.vpn_protocol=None
            router_record.vpn_ip=None
            router_record.wg_public_key=""
            router_record.encrypted_wg_private_key=""
            router_record.remote_api_port=None
            router_record.remote_winbox_port=None
            router_record.remote_forward_active=False
            router_record.remote_access_cidr=""
            router_record.connection_status="pending"
            router_record.last_seen_at=None
        cleanup_db.commit()
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}

    defaults=client.get("/api/vpn/server-settings/wireguard",headers=headers)
    assert defaults.status_code==200
    assert defaults.json()["listen_port"]==51820
    assert defaults.json()["service_state"]=="not_configured"

    saved=client.put("/api/vpn/server-settings/wireguard",headers=headers,json={
        "protocol":"wireguard","endpoint":"vpn.example.test","listen_port":51820,
        "server_interface":"10.200.0.1/24","client_pool":"10.200.0.0/24",
        "dns_servers":"1.1.1.1,8.8.8.8","mtu":1420
    })
    assert saved.status_code==200
    assert len(saved.json()["public_key"])==44
    assert saved.json()["service_state"]=="not_installed_or_unverified"
    wg=api.SessionLocal().query(api.VPNServerSetting).filter_by(protocol="wireguard").one()
    assert wg.encrypted_private_key
    assert wg.encrypted_private_key != saved.json()["public_key"]
    assert "private_key" not in saved.json()
    old_public_key=wg.public_key
    old_encrypted_private=wg.encrypted_private_key
    regenerated=client.post("/api/vpn/server-settings/wireguard/regenerate-keys",headers=headers)
    assert regenerated.status_code==200
    assert regenerated.json()["success"] is True
    assert regenerated.json()["public_key"] != old_public_key
    assert "private_key" not in regenerated.json()
    api.SessionLocal().expire_all()
    refreshed_wg=api.SessionLocal().query(api.VPNServerSetting).filter_by(protocol="wireguard").one()
    assert refreshed_wg.encrypted_private_key != old_encrypted_private
    assert refreshed_wg.encrypted_private_key != refreshed_wg.public_key
    assert client.post("/api/vpn/server-settings/wireguard/regenerate-keys").status_code==401

    l2tp=client.put("/api/vpn/server-settings/l2tp",headers=headers,json={
        "protocol":"l2tp","endpoint":"vpn.example.test","listen_port":1701,
        "server_interface":"10.201.0.1/24","client_pool":"10.201.0.0/24",
        "dns_servers":"1.1.1.1","mtu":1400,"shared_secret":"Long-IPsec-Secret-123!"
    })
    assert l2tp.status_code==200
    secret=api.SessionLocal().query(api.VPNServerSetting).filter_by(protocol="l2tp").one().encrypted_secret
    assert secret != "Long-IPsec-Secret-123!"
    assert Fernet(fernet_key.encode()).decrypt(secret.encode()).decode()=="Long-IPsec-Secret-123!"

    sstp=client.put("/api/vpn/server-settings/sstp",headers=headers,json={
        "protocol":"sstp","endpoint":"vpn.example.test","listen_port":443,
        "server_interface":"10.202.0.1/24","client_pool":"10.202.0.0/24",
        "dns_servers":"9.9.9.9","mtu":1400,"domain":"vpn.example.test",
        "certificate_path":"/etc/letsencrypt/live/vpn.example.test/fullchain.pem",
        "certificate_key_path":"/etc/letsencrypt/live/vpn.example.test/privkey.pem"
    })
    assert sstp.status_code==200
    assert client.get("/api/vpn/server-settings/sstp",headers=headers).json()["domain"]=="vpn.example.test"

    invalid=client.put("/api/vpn/server-settings/sstp",headers=headers,json={
        "protocol":"sstp","endpoint":"vpn.example.test","listen_port":443,
        "server_interface":"10.203.0.1/24","client_pool":"10.204.0.0/24",
        "dns_servers":"1.1.1.1","mtu":1400,"domain":"vpn.example.test",
        "certificate_path":"/etc/ssl/cert.pem"
    })
    assert invalid.status_code==422
    unsafe=client.put("/api/vpn/server-settings/sstp",headers=headers,json={
        "protocol":"sstp","endpoint":"vpn.example.test","listen_port":443,
        "server_interface":"10.202.0.1/24","client_pool":"10.202.0.0/24",
        "dns_servers":"1.1.1.1","mtu":1400,"domain":"vpn.example.test",
        "certificate_path":"/tmp/../etc/passwd"
    })
    assert unsafe.status_code==422



def test_wireguard_server_config_preview_redacts_private_key(monkeypatch):
    from app.security import _password_hash
    from cryptography.fernet import Fernet

    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY",Fernet.generate_key().decode())
    import app.main as api
    with api.SessionLocal() as cleanup_db:
        cleanup_db.query(api.VPNClient).filter_by(protocol="wireguard").delete(synchronize_session=False)
        cleanup_db.query(api.VPNServerSetting).filter_by(protocol="wireguard").delete(synchronize_session=False)
        cleanup_db.commit()
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    saved=client.put("/api/vpn/server-settings/wireguard",headers=headers,json={
        "protocol":"wireguard","endpoint":"vpn.example.test","listen_port":51820,
        "server_interface":"10.210.0.1/24","client_pool":"10.210.0.0/24",
        "dns_servers":"1.1.1.1","mtu":1420
    })
    assert saved.status_code==200
    preview=client.get("/api/vpn/server-config/wireguard",headers=headers)
    assert preview.status_code==200
    data=preview.json()
    assert data["private_key_included"] is False
    assert "PrivateKey = [REDACTED" in data["config_preview"]
    assert data["peer_count"]==0
    assert data["service_state"]=="not_installed_or_unverified"
    assert client.get("/api/vpn/server-config/wireguard").status_code==401



def test_vpn_client_ping_endpoint(monkeypatch):
    import subprocess
    import app.main as api
    from app.security import _password_hash
    from cryptography.fernet import Fernet
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY",Fernet.generate_key().decode())
    assert client.post("/api/vpn/clients/999999/ping").status_code==401
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    server_settings=client.put("/api/vpn/server-settings/wireguard",headers=headers,json={
        "protocol":"wireguard","endpoint":"vpn.example.test","listen_port":51820,
        "server_interface":"10.200.0.1/24","client_pool":"10.200.0.0/24",
        "dns_servers":"1.1.1.1,8.8.8.8","mtu":1420
    })
    assert server_settings.status_code==200
    router=client.post("/api/routers",headers=headers,json={
        "name":"Ping CI Router","address":"ping-router.example.test","port":443,
        "username":"rmp-api","password":"Ping-Router-Secret-123!"
    })
    assert router.status_code==201
    vpn=client.post("/api/vpn/clients",headers=headers,json={
        "router_id":router.json()["id"],"name":"Ping CI Client","protocol":"wireguard",
        "client_type":"monitor_only","tunnel_ip":"10.200.0.2",
        "endpoint":"vpn.example.test","endpoint_port":51820,
        "server_public_key":server_settings.json()["public_key"]
    })
    assert vpn.status_code==201
    monkeypatch.setattr(api.shutil,"which",lambda name:"/usr/bin/ping")
    monkeypatch.setattr(api.subprocess,"run",lambda *args,**kwargs:subprocess.CompletedProcess(
        args[0],0,"3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 1.000/2.000/3.000/0.500 ms\n",""))
    response=client.post(f"/api/vpn/clients/{vpn.json()['id']}/ping",headers=headers)
    assert response.status_code==200
    data=response.json()
    assert data["reachable"] is True
    assert data["target"]=="10.200.0.2"
    assert data["packet_loss_percent"]==0
    assert data["latency_ms"]==2.0
    assert data["status"]=="reachable"
    with api.SessionLocal() as db:
        vpn_item=db.get(api.VPNClient,vpn.json()["id"])
        peer_key=vpn_item.client_public_key
    peer={"public_key":peer_key,"endpoint":"198.51.100.10:51820","allowed_ips":"10.200.0.2/32",
          "latest_handshake":int(api.datetime.now(api.timezone.utc).timestamp()),
          "rx_bytes":4096,"tx_bytes":2048,"persistent_keepalive":"25"}
    class FakeControl:
        def __enter__(self): return self
        def __exit__(self,*args): return False
        def settimeout(self,value): pass
        def connect(self,path): pass
        def sendall(self,data): pass
        def recv(self,size): return api.json.dumps({"success":True,"output":api.json.dumps([peer])}).encode()+b"\n"
    from types import SimpleNamespace
    monkeypatch.setattr(api,"socket",SimpleNamespace(AF_UNIX=1,SOCK_STREAM=1,socket=lambda *args,**kwargs:FakeControl()))
    live=client.get("/api/vpn/clients/live-status?protocol=wireguard",headers=headers)
    assert live.status_code==200
    live_item=live.json()["items"][0]
    assert live_item["tunnel_state"]=="online"
    assert live_item["rx_bytes"]==4096
    assert live_item["tx_bytes"]==2048

def test_router_probe_requires_network_authorization(monkeypatch):
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")

    assert client.post("/api/routers/123/probe").status_code==401
    login=client.post("/api/login",json={
        "username":"admin","password":"Test-Admin-Password-123!"
    })
    assert login.status_code==200
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    assert client.post("/api/routers/999999/probe",headers=headers).status_code==404


def test_router_ppp_session_management_requires_network_authorization(monkeypatch):
    from app.security import _password_hash
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")

    assert client.get("/api/routers/123/ppp-active").status_code==401
    assert client.delete("/api/routers/123/ppp-active/%2AA").status_code==401

    login=client.post("/api/login",json={
        "username":"admin","password":"Test-Admin-Password-123!"
    })
    assert login.status_code==200
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    # Authenticated users still receive a normal not-found response for an unknown router.
    assert client.get("/api/routers/999999/ppp-active",headers=headers).status_code==404
    assert client.delete("/api/routers/999999/ppp-active/%2AA",headers=headers).status_code==404


def test_radius_disconnect_uses_configured_mikrotik_coa_port(monkeypatch):
    from app.security import _password_hash
    import app.main as api
    from sqlalchemy.pool import StaticPool

    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_COA_PORT","4812")
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}

    radius_test_engine=api.create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(api.text("CREATE TABLE nas (id INTEGER PRIMARY KEY, nasname TEXT, secret TEXT)"))
        conn.execute(api.text("CREATE TABLE radacct (radacctid INTEGER PRIMARY KEY, username TEXT, nasipaddress TEXT, acctsessionid TEXT, acctstoptime TEXT)"))
        conn.execute(api.text("INSERT INTO nas (nasname,secret) VALUES ('192.0.2.10','shared-secret-test')"))
        conn.execute(api.text("INSERT INTO radacct (username,nasipaddress,acctsessionid,acctstoptime) VALUES ('coa-user','192.0.2.10','session-123',NULL)"))
        conn.execute(api.text("INSERT INTO nas (nasname,secret) VALUES ('192.0.2.11','shared-secret-test')"))
        conn.execute(api.text("INSERT INTO radacct (username,nasipaddress,acctsessionid,acctstoptime) VALUES ('coa-user','192.0.2.11\\nNAS-IP-Address = 127.0.0.1','session-evil',NULL)"))
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    monkeypatch.setattr(api.shutil,"which",lambda name:"/usr/bin/radclient")
    captured={}
    class FakeProcess:
        returncode=0
        async def communicate(self,payload):
            captured["payload"]=payload.decode()
            return (b"Disconnect-ACK",b"")
    async def fake_create_subprocess_exec(*args,**kwargs):
        captured["args"]=args
        return FakeProcess()
    monkeypatch.setattr(api.asyncio,"create_subprocess_exec",fake_create_subprocess_exec)

    response=client.post("/api/radius/disconnect/coa-user",headers=headers)
    assert response.status_code==200
    assert response.json()["sessions_found"]==2
    assert response.json()["disconnected"]==1
    assert "192.0.2.10:4812" in captured["args"]
    assert not any("192.0.2.11" in str(arg) for arg in captured["args"])
    assert 'Acct-Session-Id = "session-123"' in captured["payload"]
    radius_test_engine.dispose()


def test_radius_coa_port_rejects_invalid_configuration(monkeypatch):
    import app.main as api
    monkeypatch.setenv("RADIUS_COA_PORT","70000")
    try:
        api._radius_coa_port()
        assert False,"invalid CoA port must be rejected"
    except api.HTTPException as exc:
        assert exc.status_code==503


def test_remote_router_sstp_provision_registers_radius_and_applies_server(monkeypatch):
    from app.security import _password_hash
    from cryptography.fernet import Fernet
    import app.main as api
    from sqlalchemy.pool import StaticPool

    radius_test_engine=api.create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(api.text("CREATE TABLE radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(api.text("CREATE TABLE radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(api.text("CREATE TABLE nas (id INTEGER PRIMARY KEY AUTOINCREMENT, nasname TEXT UNIQUE, shortname TEXT, type TEXT, secret TEXT, description TEXT)"))
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    applied=[]
    def fake_accel_action(payload,request,db):
        applied.append(payload)
        if payload.get("action")=="status":
            return {"service_state":"active"}
        return {"success":True,"message":"ACCEL-PPP restarted"}
    monkeypatch.setattr(api,"accel_ppp_server_action",fake_accel_action)
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY",Fernet.generate_key().decode())

    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    assert login.status_code==200
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    router=client.post("/api/routers",headers=headers,json={
        "name":"Remote SSTP Router","address":"remote-sstp-router.example.test",
        "port":443,"username":"rmp-api","password":"Router-Secret-123!"
    })
    assert router.status_code==201

    settings=client.put("/api/vpn/server-settings/sstp",headers=headers,json={
        "protocol":"sstp","endpoint":"vpn.example.test","listen_port":443,
        "server_interface":"10.202.0.1/24","client_pool":"10.202.0.0/24",
        "dns_servers":"1.1.1.1","mtu":1420,"domain":"vpn.example.test",
        "certificate_path":"/etc/ssl/certs/rmp-test.pem",
        "certificate_key_path":"/etc/ssl/private/rmp-test.key"
    })
    assert settings.status_code==200

    provision=client.post(f"/api/routers/{router.json()['id']}/remote-vpn/provision",
        headers=headers,json={"protocol":"sstp","client_type":"monitor_only"})
    assert provision.status_code==201,provision.text
    body=provision.json()
    assert body["vpn_ip"].startswith("10.202.0.")
    assert body["server_peer_status"]=="applied"
    assert "sstp-client" in body["routeros_script"]
    assert "verify-server-certificate=yes" in body["routeros_script"]
    assert applied==[{"action":"apply","protocol":"sstp"},{"action":"status","protocol":"sstp"},{"action":"restart","protocol":"sstp"}]

    with radius_test_engine.connect() as conn:
        checks=conn.execute(api.text("SELECT username,attribute,value FROM radcheck")).all()
        replies=conn.execute(api.text("SELECT username,attribute,value FROM radreply")).all()
    assert len(checks)==1 and checks[0][1]=="Cleartext-Password"
    assert len(replies)==1 and replies[0][1]=="Framed-IP-Address"
    assert replies[0][2]==body["vpn_ip"]

    status=client.get(f"/api/routers/{router.json()['id']}/remote-vpn",headers=headers)
    assert status.status_code==200
    assert status.json()["vpn_protocol"]=="sstp"
    assert status.json()["connection_status"]=="pending"

    db=api.SessionLocal()
    try:
        managed_router=db.get(api.MikrotikRouter,router.json()["id"])
        managed_router.connection_status="online"
        db.commit()
    finally:
        db.close()
    forward_actions=[]
    monkeypatch.setattr(api,"_remote_port_forward_control",
        lambda action,managed_router,server_ip,server_network,source_cidr=None,winbox_enabled=None: forward_actions.append((action,managed_router.id,server_ip,server_network,source_cidr,winbox_enabled)) or {"success":True})
    forwarding=client.post(f"/api/routers/{router.json()['id']}/remote-vpn/port-forward",
        headers=headers,json={"action":"activate","source_cidr":"8.8.8.8/32"})
    assert forwarding.status_code==200,forwarding.text
    assert forwarding.json()["active"] is True
    assert forwarding.json()["remote_winbox_address"].startswith("vpn.example.test:")
    
    deleted=client.delete(f"/api/vpn/clients/{body['vpn_client_id']}",headers=headers)
    assert deleted.status_code==200,deleted.text
    assert deleted.json()["server_config_ready"] is True
    assert forward_actions==[("activate",router.json()["id"],"10.202.0.1","10.202.0.0/24","8.8.8.8/32",True),("deactivate",router.json()["id"],"10.202.0.1","10.202.0.0/24","8.8.8.8/32",True)]
    with radius_test_engine.connect() as conn:
        assert conn.execute(api.text("SELECT COUNT(*) FROM radcheck")).scalar_one()==0
        assert conn.execute(api.text("SELECT COUNT(*) FROM radreply")).scalar_one()==0
    router_status=client.get(f"/api/routers/{router.json()['id']}/remote-vpn",headers=headers)
    assert router_status.status_code==200
    assert router_status.json()["vpn_ip"] is None
    assert len(applied)==6

def test_reseller_voucher_radius_provisioning(monkeypatch):
    from app.security import _password_hash
    import app.main as api
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import StaticPool
    from cryptography.fernet import Fernet
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY",Fernet.generate_key().decode())
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    assert login.status_code==200
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    radius_test_engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(text("CREATE TABLE radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(text("CREATE TABLE radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(text("CREATE TABLE nas (id INTEGER PRIMARY KEY AUTOINCREMENT, nasname TEXT, shortname TEXT, type TEXT, secret TEXT, description TEXT)"))
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    plan=client.post("/api/plans",headers=headers,json={"name":"Voucher Integration Plan","download_mbps":25,"upload_mbps":8,"validity_days":14,"price":10000,"session_timeout":7200})
    assert plan.status_code==201
    parent=client.post("/api/resellers",headers=headers,json={"name":"Voucher Parent Agent","commission_percent":5})
    assert parent.status_code==201
    child=client.post("/api/resellers",headers=headers,json={"name":"Voucher Child Agent","parent_reseller_id":parent.json()["id"]})
    assert child.status_code==201
    assert client.post(f"/api/resellers/{child.json()['id']}/wallet/credit",headers=headers,json={"amount":50000,"note":"CI"}).status_code==200
    batch=client.post("/api/vouchers/batch",headers=headers,json={"plan_id":plan.json()["id"],"quantity":2,"reseller_id":child.json()["id"],"expires_in_days":90})
    assert batch.status_code==201,batch.text
    assert len(batch.json()["codes"])==2
    parent_ledger=client.get(f"/api/resellers/{parent.json()['id']}/ledger",headers=headers).json()
    assert any(x["entry_type"]=="commission" and float(x["amount"])==1000 for x in parent_ledger)
    code=batch.json()["codes"][0]
    redeemed=client.post("/api/vouchers/redeem",headers=headers,json={"code":code,"username":"voucher-live-user","full_name":"Voucher Live User","phone":"000"})
    assert redeemed.status_code==201,redeemed.text
    with radius_test_engine.connect() as conn:
        password=conn.execute(text("SELECT value FROM radcheck WHERE username='voucher-live-user' AND attribute='Cleartext-Password'")).scalar_one()
        timeout=conn.execute(text("SELECT value FROM radreply WHERE username='voucher-live-user' AND attribute='Session-Timeout'")).scalar_one()
    assert password==code
    assert str(timeout)=="7200"
    assert client.post("/api/vouchers/redeem",headers=headers,json={"code":code,"username":"voucher-live-user2","full_name":"Second User","phone":""}).status_code==409


def test_radius_usage_sampling_counts_sessions_across_midnight(monkeypatch):
    import app.main as api
    from datetime import datetime, timezone, timedelta
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import StaticPool
    radius_test_engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(text("""CREATE TABLE radacct (
            radacctid INTEGER PRIMARY KEY, username TEXT, nasipaddress TEXT,
            acctsessionid TEXT, acctstarttime TEXT, acctstoptime TEXT,
            acctinputoctets INTEGER, acctinputgigawords INTEGER,
            acctoutputoctets INTEGER, acctoutputgigawords INTEGER
        )"""))
        now=datetime(2027,1,2,12,0,tzinfo=timezone.utc)
        started=now-timedelta(days=1,hours=5)
        conn.execute(text("""INSERT INTO radacct
            (radacctid,username,nasipaddress,acctsessionid,acctstarttime,acctstoptime,
             acctinputoctets,acctinputgigawords,acctoutputoctets,acctoutputgigawords)
            VALUES (1,'quota-cross-midnight','10.254.254.2','session-1',:started,NULL,100,0,200,0)"""),
            {"started":started.isoformat()})
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    db=api.SessionLocal()
    try:
        api._sample_radius_usage(db,now)
        first_daily=db.query(api.RadiusUsageSample).filter_by(username="quota-cross-midnight").with_entities(
            api.func.coalesce(api.func.sum(api.RadiusUsageSample.daily_bytes),0)).scalar()
        first_monthly=db.query(api.RadiusUsageSample).filter_by(username="quota-cross-midnight").with_entities(
            api.func.coalesce(api.func.sum(api.RadiusUsageSample.monthly_bytes),0)).scalar()
        assert int(first_daily or 0)==0
        assert int(first_monthly or 0)==300
        with radius_test_engine.begin() as conn:
            conn.execute(text("UPDATE radacct SET acctinputoctets=150,acctoutputoctets=280 WHERE radacctid=1"))
        api._sample_radius_usage(db,now+timedelta(minutes=1))
        daily=db.query(api.RadiusUsageSample).filter_by(username="quota-cross-midnight").with_entities(
            api.func.coalesce(api.func.sum(api.RadiusUsageSample.daily_bytes),0)).scalar()
        monthly=db.query(api.RadiusUsageSample).filter_by(username="quota-cross-midnight").with_entities(
            api.func.coalesce(api.func.sum(api.RadiusUsageSample.monthly_bytes),0)).scalar()
        assert int(daily or 0)==130
        assert int(monthly or 0)==430
    finally:
        db.close()


def test_reseller_wallet_funds_subscription_renewal_atomically(monkeypatch):
    from app.security import _password_hash
    from datetime import date, timedelta
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    plan=client.post("/api/plans",headers=headers,json={
        "name":"Agent Renewal Plan","download_mbps":30,"upload_mbps":10,
        "validity_days":30,"price":12000
    })
    assert plan.status_code==201
    subscriber=client.post("/api/subscribers",headers=headers,json={
        "username":"agent-renew-user","full_name":"Agent Renewal User","phone":"000"
    })
    assert subscriber.status_code==201
    start=date.today()
    end=start+timedelta(days=3)
    subscription=client.post("/api/subscriptions",headers=headers,json={
        "subscriber_id":subscriber.json()["id"],"plan_id":plan.json()["id"],
        "start_date":start.isoformat(),"end_date":end.isoformat()
    })
    assert subscription.status_code==201
    parent=client.post("/api/resellers",headers=headers,json={
        "name":"Renewal Parent Agent","commission_percent":5
    })
    child=client.post("/api/resellers",headers=headers,json={
        "name":"Renewal Child Agent","parent_reseller_id":parent.json()["id"]
    })
    assert parent.status_code==201 and child.status_code==201
    assert client.post(f"/api/resellers/{child.json()['id']}/wallet/credit",headers=headers,
        json={"amount":50000,"note":"Renewal test funding"}).status_code==200
    renewed=client.post(
        f"/api/resellers/{child.json()['id']}/subscriptions/{subscription.json()['id']}/renew",
        headers=headers,json={"reference":"CI-RENEW-001"}
    )
    assert renewed.status_code==201,renewed.text
    data=renewed.json()
    assert data["start_date"]==(end+timedelta(days=1)).isoformat()
    assert data["end_date"]==(end+timedelta(days=30)).isoformat()
    assert float(data["wallet_balance"])==38000
    assert data["radius_synced"] is False
    child_ledger=client.get(f"/api/resellers/{child.json()['id']}/ledger",headers=headers).json()
    assert any(x["entry_type"]=="debit" and x["reference_type"]=="subscription_renewal" and float(x["amount"])==12000 for x in child_ledger)
    parent_ledger=client.get(f"/api/resellers/{parent.json()['id']}/ledger",headers=headers).json()
    assert any(x["entry_type"]=="commission" and x["reference_type"]=="subscription_renewal" and float(x["amount"])==600 for x in parent_ledger)
    duplicate=client.post(
        f"/api/resellers/{child.json()['id']}/subscriptions/{subscription.json()['id']}/renew",
        headers=headers,json={"reference":"CI-RENEW-001"}
    )
    assert duplicate.status_code==409


def test_plan_speed_change_updates_radreply_and_sends_live_coa(monkeypatch):
    from app.security import _password_hash
    from datetime import date, timedelta
    import app.main as api
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import StaticPool
    from cryptography.fernet import Fernet
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY",Fernet.generate_key().decode())
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    radius_test_engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(text("CREATE TABLE radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(text("CREATE TABLE radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    coa_calls=[]
    monkeypatch.setattr(api,"_send_radius_coa_username",lambda username,attrs: coa_calls.append((username,attrs)) or {"sent":1,"acknowledged":1,"errors":[]})
    plan=client.post("/api/plans",headers=headers,json={
        "name":"Live Speed Change Plan","download_mbps":10,"upload_mbps":2,
        "validity_days":30,"price":15000
    })
    subscriber=client.post("/api/subscribers",headers=headers,json={
        "username":"coa-speed-user","full_name":"CoA Speed User","phone":"000"
    })
    assert plan.status_code==201 and subscriber.status_code==201
    today=date.today()
    subscription=client.post("/api/subscriptions",headers=headers,json={
        "subscriber_id":subscriber.json()["id"],"plan_id":plan.json()["id"],
        "start_date":today.isoformat(),"end_date":(today+timedelta(days=29)).isoformat()
    })
    assert subscription.status_code==201
    credential=client.post(f"/api/subscribers/{subscriber.json()['id']}/credentials",headers=headers,
        json={"password":"Strong-RADIUS-Pass-123"})
    assert credential.status_code==200
    coa_calls.clear()
    updated=client.put(f"/api/plans/{plan.json()['id']}",headers=headers,json={
        "name":"Live Speed Change Plan","download_mbps":50,"upload_mbps":20,
        "validity_days":30,"price":15000,"daily_quota_bytes":0,"monthly_quota_bytes":0,
        "fup_download_mbps":0,"fup_upload_mbps":0,"mikrotik_address_list":"",
        "framed_pool":"","idle_timeout":0,"session_timeout":0,
        "mikrotik_recv_limit_bytes":0,"mikrotik_xmit_limit_bytes":0
    })
    assert updated.status_code==200,updated.text
    assert coa_calls and coa_calls[-1][0]=="coa-speed-user"
    assert coa_calls[-1][1]["Mikrotik-Rate-Limit"]=="20M/50M"
    with radius_test_engine.connect() as conn:
        rate=conn.execute(text("SELECT value FROM radreply WHERE username='coa-speed-user' AND attribute='Mikrotik-Rate-Limit'")).scalar_one()
    assert rate=="20M/50M"


def test_router_vpn_ping_executes_real_icmp_target(monkeypatch):
    from app.security import _password_hash
    from types import SimpleNamespace
    import app.main as api
    from cryptography.fernet import Fernet
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY",Fernet.generate_key().decode())
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    router=client.post("/api/routers",headers=headers,json={
        "name":"ICMP VPN Test Router","address":"192.0.2.99","port":443,
        "username":"rmp-api","password":"Router-Secret-123!"
    })
    assert router.status_code==201
    db=api.SessionLocal()
    try:
        item=db.get(api.MikrotikRouter,router.json()["id"])
        item.vpn_ip="10.254.254.22"
        db.commit()
    finally:
        db.close()
    calls=[]
    monkeypatch.setattr(api.shutil,"which",lambda name,path=None:"/usr/bin/ping" if name=="ping" else None)
    monkeypatch.setattr(api.subprocess,"run",lambda args,**kwargs:calls.append((args,kwargs)) or SimpleNamespace(
        returncode=0,stdout="64 bytes from 10.254.254.22: icmp_seq=1 ttl=64 time=1.23 ms",stderr=""
    ))
    response=client.post(f"/api/routers/{router.json()['id']}/ping",headers=headers)
    assert response.status_code==200,response.text
    assert response.json()["reachable"] is True
    assert response.json()["latency_ms"]==1.23
    assert calls[0][0][-1]=="10.254.254.22"
    assert "-c" in calls[0][0] and "1" in calls[0][0]


def test_remote_l2tp_onboarding_uses_l2tp_ipsec_and_registers_ppp_credentials(monkeypatch):
    from app.security import _password_hash
    import app.main as api
    from sqlalchemy import create_engine
    from sqlalchemy.pool import StaticPool
    from cryptography.fernet import Fernet

    radius_test_engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(api.text("CREATE TABLE radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(api.text("CREATE TABLE radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(api.text("CREATE TABLE nas (id INTEGER PRIMARY KEY AUTOINCREMENT, nasname TEXT UNIQUE, shortname TEXT, type TEXT, secret TEXT, description TEXT)"))
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY",Fernet.generate_key().decode())
    actions=[]
    def fake_accel_action(payload,request,db):
        actions.append(payload)
        if payload["action"]=="status":
            return {"service_state":"active"}
        return {"success":True,"message":"ACCEL-PPP restarted"}
    monkeypatch.setattr(api,"accel_ppp_server_action",fake_accel_action)

    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    settings=client.put("/api/vpn/server-settings/l2tp",headers=headers,json={
        "protocol":"l2tp","endpoint":"vpn.example.test","listen_port":1701,
        "server_interface":"10.203.0.1/24","client_pool":"10.203.0.0/24",
        "dns_servers":"1.1.1.1","mtu":1400,"shared_secret":"Long-L2TP-IPsec-Secret-123!"
    })
    assert settings.status_code==200,settings.text
    router=client.post("/api/routers",headers=headers,json={
        "name":"Remote L2TP Router","address":"remote-l2tp-router.example.test",
        "port":443,"username":"rmp-api","password":"Router-Secret-123!"
    })
    assert router.status_code==201,router.text
    provision=client.post(f"/api/routers/{router.json()['id']}/remote-vpn/provision",
        headers=headers,json={"protocol":"l2tp","client_type":"monitor_only"})
    assert provision.status_code==201,provision.text
    body=provision.json()
    script=body["routeros_script"]
    assert body["protocol"]=="l2tp"
    assert "/interface l2tp-client add" in script
    assert "use-ipsec=yes" in script
    assert "ipsec-secret=" in script
    assert "sstp-client" not in script
    assert actions==[{"action":"apply","protocol":"l2tp"},{"action":"status","protocol":"l2tp"},{"action":"restart","protocol":"l2tp"}]
    with radius_test_engine.connect() as conn:
        checks=conn.execute(api.text("SELECT username,attribute,value FROM radcheck")).all()
        replies=conn.execute(api.text("SELECT username,attribute,value FROM radreply")).all()
    assert len(checks)==1
    assert checks[0][0]=="rmp-"+str(router.json()["id"])
    assert checks[0][1]=="Cleartext-Password"
    assert len(replies)==1 and replies[0][1]=="Framed-IP-Address"
    assert replies[0][2]==body["vpn_ip"]
    regenerated=client.get(f"/api/vpn/clients/{body['vpn_client_id']}/routeros-script",headers=headers)
    assert regenerated.status_code==200,regenerated.text
    assert "use-ipsec=yes" in regenerated.json()["routeros_script"]
    assert "ipsec-secret=" in regenerated.json()["routeros_script"]


def test_internal_coa_sender_uses_active_nas_secret_and_requires_ack(monkeypatch):
    import app.main as api
    from sqlalchemy import create_engine
    from sqlalchemy.pool import StaticPool

    radius_test_engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(api.text("CREATE TABLE radacct (username TEXT, nasipaddress TEXT, acctsessionid TEXT, acctstoptime TEXT)"))
        conn.execute(api.text("CREATE TABLE nas (nasname TEXT, secret TEXT)"))
        conn.execute(api.text("INSERT INTO radacct VALUES ('coa-live-user','192.0.2.44','session-44',NULL)"))
        conn.execute(api.text("INSERT INTO nas VALUES ('192.0.2.44','Radius-Secret-44')"))
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    monkeypatch.setattr(api.shutil,"which",lambda name:"/usr/bin/radclient")
    captured={}
    class Process:
        returncode=0
        stdout="CoA-ACK"
        stderr=""
    def fake_run(args,**kwargs):
        captured["args"]=args
        captured["packet"]=kwargs["input"]
        captured["secret"]=open(args[args.index("-S")+1],encoding="utf-8").read()
        return Process()
    monkeypatch.setattr(api.subprocess,"run",fake_run)
    result=api._send_radius_coa_username("coa-live-user",{"Mikrotik-Rate-Limit":"10M/50M"})
    assert result=={"sent":1,"acknowledged":1,"errors":[]}
    assert captured["args"][-2:]==["192.0.2.44:3799","coa"]
    assert captured["secret"]=="Radius-Secret-44"
    assert 'Acct-Session-Id = "session-44"' in captured["packet"]
    assert 'Mikrotik-Rate-Limit = "10M/50M"' in captured["packet"]
    radius_test_engine.dispose()


def test_subscriber_sync_writes_multivendor_radius_attributes_and_mac_binding(monkeypatch):
    from app.security import _password_hash
    from datetime import date,timedelta
    import app.main as api
    from sqlalchemy import create_engine
    from sqlalchemy.pool import StaticPool
    from cryptography.fernet import Fernet

    radius_test_engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
    with radius_test_engine.begin() as conn:
        conn.execute(api.text("CREATE TABLE radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
        conn.execute(api.text("CREATE TABLE radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT)"))
    monkeypatch.setattr(api,"radius_engine",radius_test_engine)
    monkeypatch.setenv("ADMIN_USERNAME","admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH",_password_hash.hash("Test-Admin-Password-123!"))
    monkeypatch.setenv("JWT_SECRET","ci-secret-key-with-at-least-32-characters-long")
    monkeypatch.setenv("RADIUS_FERNET_KEY",Fernet.generate_key().decode())
    login=client.post("/api/login",json={"username":"admin","password":"Test-Admin-Password-123!"})
    headers={"Authorization":"Bearer "+login.json()["access_token"]}
    plan=client.post("/api/plans",headers=headers,json={
        "name":"Multi Vendor Policy Plan","download_mbps":50,"upload_mbps":10,
        "validity_days":30,"price":18000,"mikrotik_address_list":"SUBSCRIBERS",
        "framed_pool":"standard-pool","idle_timeout":600,"session_timeout":3600,
        "mikrotik_recv_limit_bytes":102400,"mikrotik_xmit_limit_bytes":204800
    })
    assert plan.status_code==201,plan.text
    subscriber=client.post("/api/subscribers",headers=headers,json={
        "username":"vendor-policy-user","full_name":"Vendor Policy User","phone":"000",
        "calling_station_id":"aa-bb-cc-dd-ee-ff","framed_ip_address":"10.88.0.8"
    })
    assert subscriber.status_code==201,subscriber.text
    today=date.today()
    subscription=client.post("/api/subscriptions",headers=headers,json={
        "subscriber_id":subscriber.json()["id"],"plan_id":plan.json()["id"],
        "start_date":today.isoformat(),"end_date":(today+timedelta(days=29)).isoformat()
    })
    assert subscription.status_code==201,subscription.text
    credential=client.post(f"/api/subscribers/{subscriber.json()['id']}/credentials",headers=headers,
        json={"password":"Strong-RADIUS-Pass-123"})
    assert credential.status_code==200,credential.text
    with radius_test_engine.connect() as conn:
        checks={row["attribute"]:row["value"] for row in conn.execute(
            api.text("SELECT attribute,value FROM radcheck WHERE username='vendor-policy-user'")).mappings()}
        replies={row["attribute"]:row["value"] for row in conn.execute(
            api.text("SELECT attribute,value FROM radreply WHERE username='vendor-policy-user'")).mappings()}
    assert checks["Calling-Station-Id"]=="AA:BB:CC:DD:EE:FF"
    assert replies["Mikrotik-Rate-Limit"]=="10M/50M"
    assert replies["WISPr-Bandwidth-Max-Down"]=="50000000"
    assert replies["WISPr-Bandwidth-Max-Up"]=="10000000"
    assert replies["Mikrotik-Address-List"]=="SUBSCRIBERS"
    assert replies["Framed-Pool"]=="standard-pool"
    assert replies["Idle-Timeout"]=="600"
    assert replies["Mikrotik-Recv-Limit"]=="102400"
    assert replies["Mikrotik-Xmit-Limit"]=="204800"
    assert replies["Framed-IP-Address"]=="10.88.0.8"
    assert int(replies["Session-Timeout"])<=3600
    radius_test_engine.dispose()
