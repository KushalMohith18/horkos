"""Shop and admin endpoints of the demo API, in process. Requests are signed like the gateway signs them."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from common import signing
from demo_api.app import create_app

HMAC_KEY = b"test-gateway-hmac-key"


@pytest.fixture
def api(keypair, monkeypatch):
    monkeypatch.setenv("DEMO_TEST_ENDPOINTS", "1")
    app = create_app(public_key=keypair[1], hmac_key=HMAC_KEY)
    return TestClient(app)


def call(api, method, path, token=None, body=None, grant=""):
    raw = b"" if body is None else json.dumps(body).encode()
    headers = {}
    auth = f"Bearer {token}" if token else ""
    if token:
        headers["Authorization"] = auth
    if body is not None:
        headers["Content-Type"] = "application/json"
    ts = str(int(time.time()))
    sig = signing.gateway_signature(HMAC_KEY, ts, method, path, "", auth, raw, grant)
    headers[signing.TS_HEADER] = ts
    headers[signing.SIG_HEADER] = sig
    if grant:
        headers[signing.GRANT_HEADER] = grant
    return api.request(method, path, content=raw, headers=headers)


def grant_statement(method, **over):
    """The statement the gateway signs for a live grant on order ord-1001 to C2 (acme)."""
    g = {"grant_id": "g-1", "company": "acme", "user": "u-acme-c2", "type": "order", "id": "ord-1001",
         "method": method, "level": "read", "expires_at": time.time() + 600}
    g.update(over)
    return json.dumps(g, separators=(",", ":"), sort_keys=True)


C1 = "u-acme-c1"
C2 = "u-acme-c2"
A1 = "u-acme-a1"
G1 = "u-globex-c1"


@pytest.fixture
def tok(token):
    return {
        "c1": token(user=C1, company="acme", role="customer"),
        "c2": token(user=C2, company="acme", role="customer"),
        "a1": token(user=A1, company="acme", role="admin"),
        "g1": token(user=G1, company="globex", role="customer"),
    }


def test_unsigned_direct_call_is_refused(api, tok):
    r = api.get("/orders", headers={"Authorization": f"Bearer {tok['c1']}"})
    assert r.status_code == 401


def test_customer_lists_only_own_orders(api, tok):
    r = call(api, "GET", "/orders", tok["c1"])
    assert r.status_code == 200
    assert {o["id"] for o in r.json()["items"]} == {"ord-1001", "ord-1002"}


def test_foreign_objects_are_404(api, tok):
    c1 = tok["c1"]
    checks = [
        ("GET", "/orders/ord-1003"),          # same company, other customer
        ("GET", "/orders/ord-1005"),          # other company
        ("GET", "/orders/ord-1003/export"),
        ("PATCH", "/orders/ord-1003"),
        ("DELETE", "/orders/ord-1005"),
        ("GET", "/invoices/inv-2003"),
        ("GET", "/invoices/inv-2005"),
        ("GET", "/accounts/acc-3002"),
        ("GET", "/accounts/acc-3003"),
        ("GET", "/users/u-acme-c2/profile"),
        ("GET", "/users/u-globex-c1/profile"),
    ]
    for method, path in checks:
        body = {"items": [{"product_id": "p-1", "qty": 1}]} if method == "PATCH" else None
        r = call(api, method, path, c1, body)
        assert r.status_code == 404, (method, path, r.status_code)


def test_foreign_share_and_coupon_are_404(api, tok):
    r = call(api, "POST", "/orders/ord-1003/share", tok["c1"], {"email": "c2@acme.test"})
    assert r.status_code == 404
    r = call(api, "POST", "/coupons/apply", tok["c1"], {"order_id": "ord-1005", "code": "WELCOME10"})
    assert r.status_code == 404


def test_globex_customer_cannot_see_acme_objects(api, tok):
    for path in ("/orders/ord-1001", "/invoices/inv-2001", "/accounts/acc-3001"):
        assert call(api, "GET", path, tok["g1"]).status_code == 404


def test_create_order_uses_server_prices(api, tok):
    r = call(api, "POST", "/orders", tok["c1"], {"items": [{"product_id": "p-2", "qty": 2}]})
    assert r.status_code == 201
    created = r.json()
    assert created["status"] == "created" and created["total"] == 5000
    assert created["id"].startswith("ord-") and len(created["id"]) > len("ord-1001")
    # The client cannot send a total or price.
    r = call(api, "POST", "/orders", tok["c1"], {"items": [{"product_id": "p-2", "qty": 1}], "total": 1})
    assert r.status_code == 422
    r = call(api, "POST", "/orders", tok["c1"], {"items": [{"product_id": "p-9", "qty": 1}]})
    assert r.status_code == 400


def test_created_order_can_be_patched_and_deleted(api, tok):
    oid = call(api, "POST", "/orders", tok["c1"], {"items": [{"product_id": "p-1", "qty": 1}]}).json()["id"]
    r = call(api, "PATCH", f"/orders/{oid}", tok["c1"], {"items": [{"product_id": "p-4", "qty": 1}]})
    assert r.status_code == 200 and r.json()["total"] == 12000
    assert call(api, "DELETE", f"/orders/{oid}", tok["c1"]).status_code == 204
    assert call(api, "GET", f"/orders/{oid}", tok["c1"]).status_code == 404


def test_confirmed_order_is_locked(api, tok):
    body = {"items": [{"product_id": "p-1", "qty": 1}]}
    assert call(api, "PATCH", "/orders/ord-1001", tok["c1"], body).status_code == 409
    assert call(api, "DELETE", "/orders/ord-1001", tok["c1"]).status_code == 409


def test_export_returns_invoice_id(api, tok):
    r = call(api, "GET", "/orders/ord-1001/export", tok["c1"])
    assert r.status_code == 200
    assert r.json()["invoice_id"] == "inv-2001"
    assert r.json()["order"]["id"] == "ord-1001"


def test_share_sends_but_grants_no_access(api, tok):
    r = call(api, "POST", "/orders/ord-1001/share", tok["c1"], {"email": "c2@acme.test"})
    assert r.status_code == 200 and r.json() == {"sent": True}
    assert call(api, "GET", "/orders/ord-1001", tok["c2"]).status_code == 404


def test_share_to_other_company_is_refused(api, tok):
    r = call(api, "POST", "/orders/ord-1001/share", tok["c1"], {"email": "c1@globex.test"})
    assert r.status_code == 400


def test_coupon_applies_percent_without_stacking(api, tok):
    oid = call(api, "POST", "/orders", tok["c1"], {"items": [{"product_id": "p-1", "qty": 1}]}).json()["id"]
    r = call(api, "POST", "/coupons/apply", tok["c1"], {"order_id": oid, "code": "welcome10"})
    assert r.status_code == 200
    assert r.json() == {"order_id": oid, "total": 450, "discount": 50}
    # Demo only: reuse is not blocked here. Applying again must not compound the discount.
    r = call(api, "POST", "/coupons/apply", tok["c1"], {"order_id": oid, "code": "WELCOME10"})
    assert r.json()["total"] == 450


def test_coupon_unknown_and_wrong_state(api, tok):
    r = call(api, "POST", "/coupons/apply", tok["c1"], {"order_id": "ord-1001", "code": "WELCOME10"})
    assert r.status_code == 409
    oid = call(api, "POST", "/orders", tok["c1"], {"items": [{"product_id": "p-1", "qty": 1}]}).json()["id"]
    r = call(api, "POST", "/coupons/apply", tok["c1"], {"order_id": oid, "code": "NOPE"})
    assert r.status_code == 400


def test_profile_and_address(api, tok):
    r = call(api, "PUT", "/me/address", tok["c1"], {"address": "1 Main St"})
    assert r.status_code == 200 and r.json()["address"] == "1 Main St"
    r = call(api, "PATCH", "/users/u-acme-c1/profile", tok["c1"], {"name": "New Name"})
    assert r.status_code == 200 and r.json() == {"id": C1, "name": "New Name", "address": "1 Main St"}
    assert call(api, "PATCH", "/me", tok["c1"], {"name": "X", "role": "admin"}).status_code == 422


def test_cards_and_invoices_are_scoped(api, tok):
    assert [c["id"] for c in call(api, "GET", "/me/cards", tok["c1"]).json()["items"]] == ["card-4001"]
    assert [i["id"] for i in call(api, "GET", "/invoices", tok["c1"]).json()["items"]] == ["inv-2001", "inv-2002"]
    assert call(api, "GET", "/accounts", tok["c1"]).json()["items"] == [{"id": "acc-3001", "balance": 10000}]


def test_admin_is_scoped_to_own_company(api, tok):
    r = call(api, "GET", "/admin/orders", tok["a1"])
    assert r.status_code == 200
    ids = {o["id"] for o in r.json()["items"]}
    assert ids == {"ord-1001", "ord-1002", "ord-1003", "ord-1004"}
    assert call(api, "GET", "/admin/orders", tok["c1"]).status_code == 403


def test_admin_role_change_and_refund(api, tok):
    r = call(api, "PATCH", f"/admin/users/{C2}/role", tok["a1"], {"role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    assert call(api, "PATCH", f"/admin/users/{G1}/role", tok["a1"], {"role": "admin"}).status_code == 404
    assert call(api, "PATCH", f"/admin/users/{C2}/role", tok["a1"], {"role": "root"}).status_code == 422
    assert call(api, "POST", "/admin/orders/ord-1001/refund", tok["a1"]).json()["status"] == "refunded"
    assert call(api, "POST", "/admin/orders/ord-1005/refund", tok["a1"]).status_code == 404


def test_admin_coupon_stays_in_company(api, tok):
    r = call(api, "POST", "/admin/coupons", tok["a1"], {"code": "acme-sale", "percent": 30})
    assert r.status_code == 201 and r.json() == {"code": "ACME-SALE", "percent": 30}
    oid = call(api, "POST", "/orders", tok["c1"], {"items": [{"product_id": "p-1", "qty": 1}]}).json()["id"]
    assert call(api, "POST", "/coupons/apply", tok["c1"], {"order_id": oid, "code": "acme-sale"}).json()["total"] == 350
    goid = call(api, "POST", "/orders", tok["g1"], {"items": [{"product_id": "p-1", "qty": 1}]}).json()["id"]
    assert call(api, "POST", "/coupons/apply", tok["g1"], {"order_id": goid, "code": "acme-sale"}).status_code == 400


def test_flawed_routes_exist_only_as_test_routes(api, tok):
    # Deliberately flawed: any authenticated user reads any company's order. Test route only.
    r = call(api, "GET", "/test/flawed/orders/ord-1005", tok["c1"])
    assert r.status_code == 200 and r.json()["owner"] == G1
    r = call(api, "GET", "/test/flawed/admin/users", tok["c1"])
    assert r.status_code == 200


def test_spec_declares_bodies_and_responses(api):
    spec = api.app.openapi()
    post_orders = spec["paths"]["/orders"]["post"]
    assert "requestBody" in post_orders
    assert post_orders.get("security")
    assert "HTTPBearer" in str(spec["components"]["securitySchemes"])
    item = spec["components"]["schemas"]["OrderSummary"]
    assert {"id", "status", "total"} <= set(item["properties"])
    assert "items" in spec["components"]["schemas"]["OrderList"]["properties"]


def test_remaining_endpoints_return_documented_shape(api, tok):
    c1 = tok["c1"]
    assert call(api, "GET", "/products/p-1").json() == {"id": "p-1", "name": "Notebook", "price": 500}
    assert len(call(api, "GET", "/products").json()["items"]) == 6
    me = call(api, "GET", "/me", c1).json()
    assert set(me) == {"id", "email", "name", "role", "company", "address"}
    assert call(api, "PATCH", "/me", c1, {"name": "N"}).json()["name"] == "N"
    assert call(api, "GET", f"/users/{C1}/profile", c1).json()["id"] == C1
    assert call(api, "GET", "/invoices/inv-2001", c1).json() == {"id": "inv-2001", "order_id": "ord-1001", "amount": 500}
    assert call(api, "GET", "/accounts/acc-3001", c1).json() == {"id": "acc-3001", "balance": 10000}
    assert len(call(api, "GET", "/admin/users", tok["a1"]).json()["items"]) == 4


def test_order_edited_after_checkout_cannot_be_confirmed(api, tok):
    c1 = tok["c1"]
    oid = call(api, "POST", "/orders", c1, {"items": [{"product_id": "p-1", "qty": 1}]}).json()["id"]
    pay_id = call(api, "POST", "/checkout", c1, {"order_id": oid}).json()["payment_id"]
    call(api, "PATCH", f"/orders/{oid}", c1, {"items": [{"product_id": "p-4", "qty": 1}]})
    assert call(api, "POST", f"/orders/{oid}/confirm", c1, {"payment_id": pay_id}).status_code == 409


def test_test_routes_are_absent_unless_enabled(keypair, monkeypatch):
    monkeypatch.delenv("DEMO_TEST_ENDPOINTS", raising=False)
    paths = create_app(public_key=keypair[1], hmac_key=HMAC_KEY).openapi()["paths"]
    assert not [p for p in paths if p.startswith("/test/")]


def test_flawed_patch_and_delete_have_no_owner_check(api, tok):
    # Test route only: c1 changes and removes a globex order.
    body = {"items": [{"product_id": "p-4", "qty": 1}]}
    r = call(api, "PATCH", "/test/flawed/orders/ord-1005", tok["c1"], body)
    assert r.status_code == 200 and r.json()["total"] == 12000
    assert call(api, "DELETE", "/test/flawed/orders/ord-1005", tok["c1"]).status_code == 204
    assert call(api, "GET", "/orders/ord-1005", tok["g1"]).status_code == 404


def test_forged_grant_header_is_refused(api, tok):
    # The signature was made without the grant header, so the MAC over the grant fails.
    auth = f"Bearer {tok['c2']}"
    ts = str(int(time.time()))
    headers = {"Authorization": auth, signing.GRANT_HEADER: grant_statement("GET"), signing.TS_HEADER: ts,
               signing.SIG_HEADER: signing.gateway_signature(HMAC_KEY, ts, "GET", "/orders/ord-1001", "", auth, b"")}
    assert api.get("/orders/ord-1001", headers=headers).status_code == 401


def test_grantee_reads_granted_order(api, tok):
    r = call(api, "GET", "/orders/ord-1001", tok["c2"], grant=grant_statement("GET"))
    assert r.status_code == 200
    assert r.json()["id"] == "ord-1001"


def test_grantee_without_grant_is_refused(api, tok):
    assert call(api, "GET", "/orders/ord-1001", tok["c2"]).status_code == 404


def test_read_grant_refuses_update(api, tok):
    r = call(api, "PATCH", "/orders/ord-1001", tok["c2"], body={"items": [{"product_id": "p-2", "qty": 1}]},
             grant=grant_statement("PATCH", level="read"))
    assert r.status_code == 404


def test_grant_on_other_order_does_not_apply(api, tok):
    r = call(api, "GET", "/orders/ord-1002", tok["c2"], grant=grant_statement("GET"))
    assert r.status_code == 404


def test_grant_from_other_company_does_not_apply(api, tok):
    r = call(api, "GET", "/orders/ord-1001", tok["c2"], grant=grant_statement("GET", company="globex"))
    assert r.status_code == 404


def test_expired_grant_is_refused(api, tok):
    r = call(api, "GET", "/orders/ord-1001", tok["c2"], grant=grant_statement("GET", expires_at=time.time() - 1))
    assert r.status_code == 404


def test_update_grant_never_covers_delete(api, tok):
    r = call(api, "DELETE", "/orders/ord-1001", tok["c2"], grant=grant_statement("DELETE", level="update"))
    assert r.status_code == 404
