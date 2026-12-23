import copy
import json
from pathlib import Path

import pytest

from admin.drafting import SpecError, diff, draft, load_spec
from common.rules import ObjectRef

DEMO = Path(__file__).resolve().parents[1] / "specs" / "demo-openapi.json"


@pytest.fixture(scope="module")
def rules():
    return {r.operation: r for r in draft(load_spec(DEMO.read_bytes()))}


def _ref(type_, location, name):
    return ObjectRef(type=type_, location=location, name=name)


def test_load_json_and_yaml_roundtrip():
    spec = {"paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    assert load_spec(json.dumps(spec).encode()) == spec
    assert load_spec(b"paths:\n  /x:\n    get: {}\n") == {"paths": {"/x": {"get": {}}}}


@pytest.mark.parametrize("data", [
    b"not: [valid",
    b"[1, 2]",
    b'{"info": {}}',
    b'{"paths": [], "x": 1}',
    b'{"paths": {"/a": {"get": {"responses": {"200": {"$ref": "https://evil.test/s.json"}}}}}}',
    b'{"paths": {}, "components": {"x": {"$ref": "file:///etc/passwd"}}}',
    b'{"paths": {}, "components": {"x": {"$ref": 5}}}',
    b"x" * (1024 * 1024 + 1),
])
def test_load_rejects_bad_input(data):
    with pytest.raises(SpecError):
        load_spec(data)


def test_load_accepts_local_refs_and_terminates_on_yaml_alias_cycle():
    spec = load_spec(b'paths: {}\ncomponents:\n  a: &a\n    - *a\n  b:\n    $ref: "#/components/a"\n')
    assert spec["components"]["b"] == {"$ref": "#/components/a"}


def test_demo_spec_operations_and_flags(rules):
    assert len(rules) == 37
    assert all(r.approved is False for r in rules.values())
    assert rules["GET /products"].public is True
    assert rules["GET /products"].sensitivity == "public_read"
    assert rules["GET /products"].roles == []
    assert rules["POST /auth/login"].flow == "login"
    assert rules["POST /auth/login"].sensitivity == "sensitive"
    assert rules["POST /auth/otp/resend"].flow == "otp_resend"
    assert rules["POST /webhooks/payment"].flow == "payment_webhook"
    assert rules["POST /orders/{order_id}/confirm"].flow == "confirm"
    assert rules["GET /me"].roles == ["customer", "admin"]
    assert rules["GET /me"].sensitivity == "normal"
    assert rules["GET /test/otp/{challenge_id}"].sensitivity == "sensitive"
    assert rules["GET /test/otp/{challenge_id}"].roles == []
    assert rules["GET /admin/users"].roles == ["admin"]
    assert rules["GET /admin/users"].admin_any_object is True
    assert rules["GET /orders"].admin_any_object is False


def test_demo_spec_object_refs_orders(rules):
    assert rules["GET /orders/{order_id}"].object_refs == [_ref("order", "path", "order_id")]
    assert rules["GET /orders"].object_refs == [_ref("order", "response", "items[].id")]
    assert rules["GET /me/cards"].object_refs == [_ref("card", "response", "items[].id")]
    assert rules["POST /orders"].creates.type == "order"
    assert rules["POST /orders"].creates.response_field == "id"
    assert rules["POST /orders"].object_refs == []


def test_demo_spec_object_refs_coupon_and_checkout(rules):
    assert rules["POST /coupons/apply"].object_refs == [_ref("order", "body", "order_id")]
    assert rules["POST /coupons/apply"].flow == "coupon"
    assert rules["POST /checkout"].object_refs == [_ref("order", "body", "order_id")]
    assert rules["POST /checkout"].creates.type == "payment"
    assert rules["POST /checkout"].creates.response_field == "payment_id"


def test_demo_spec_object_refs_confirm(rules):
    confirm = rules["POST /orders/{order_id}/confirm"]
    assert confirm.object_refs == [_ref("order", "path", "order_id"), _ref("payment", "body", "payment_id")]
    assert confirm.creates.type == "invoice"
    assert confirm.creates.response_field == "invoice_id"


def test_demo_spec_object_refs_export(rules):
    export = rules["GET /orders/{order_id}/export"]
    assert export.object_refs == [_ref("order", "path", "order_id"), _ref("invoice", "response", "invoice_id")]
    assert export.creates is None
    assert export.sensitivity == "normal"


def test_diff_reports_added_changed_removed():
    old = load_spec(DEMO.read_bytes())
    assert diff(old, old) == {"added": [], "changed": [], "removed": []}

    new = copy.deepcopy(old)
    del new["paths"]["/products"]
    new["paths"]["/extra"] = {"get": {"security": [{"HTTPBearer": []}], "responses": {"200": {"description": "x"}}}}
    new["paths"]["/orders/{order_id}/export"]["get"]["security"] = []
    assert diff(old, new) == {
        "added": ["GET /extra"],
        "changed": ["GET /orders/{order_id}/export"],
        "removed": ["GET /products"],
    }
