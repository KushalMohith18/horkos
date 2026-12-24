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


def test_load_accepts_local_refs_and_refuses_yaml_alias_cycle():
    spec = load_spec(b'paths: {}\ncomponents:\n  b:\n    $ref: "#/components/a"\n')
    assert spec["components"]["b"] == {"$ref": "#/components/a"}
    with pytest.raises(SpecError):  # a cycle would never finish when the spec is walked or stored
        load_spec(b'paths: {}\ncomponents:\n  a: &a\n    - *a\n')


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


SECURED = [{"HTTPBearer": []}]


def _one(path, method="get", item=None, components=None, **op):
    op.setdefault("security", SECURED)
    spec = {"paths": {path: {method: op, **(item or {})}}, "components": {"schemas": components or {}}}
    return draft(load_spec(json.dumps(spec).encode()))[0]


def _json(schema):
    return {"content": {"application/json": {"schema": schema}}}


def _obj(*names):
    return {"type": "object", "properties": {n: {"type": "string"} for n in names}}


def test_path_level_parameters_are_merged():
    order = {"in": "query", "name": "order_id"}
    rule = _one("/x", item={"parameters": [order]}, parameters=[order, {"in": "query", "name": "card_id"}])
    assert rule.object_refs == [_ref("order", "query", "order_id"), _ref("card", "query", "card_id")]


@pytest.mark.parametrize("key", ["allOf", "oneOf", "anyOf"])
def test_composed_schemas_yield_refs(key):
    schema = {key: [{"$ref": "#/components/schemas/A"}, {key: [_obj("card_id")]}]}
    rule = _one("/x", "post", requestBody=_json(schema), components={"A": _obj("order_id")})
    assert rule.object_refs == [_ref("order", "body", "order_id"), _ref("card", "body", "card_id")]
    page = {"type": "object", "properties": {"items": {"type": "array", "items": {key: [_obj("id")]}}}}
    rule = _one("/orders", responses={"200": _json({key: [page]})})
    assert rule.object_refs == [_ref("order", "response", "items[].id")]


def test_top_level_arrays_yield_refs():
    array = {"type": "array", "items": {"$ref": "#/components/schemas/A"}}
    parts = {"A": _obj("id", "user_id")}
    rule = _one("/orders", responses={"200": _json(array)}, components=parts)
    assert rule.object_refs == [_ref("order", "response", "[].id"), _ref("user", "response", "[].user_id")]
    rule = _one("/x", "post", requestBody=_json(array), components=parts)
    assert rule.object_refs == [_ref("user", "body", "[].user_id")]


def test_self_referencing_and_long_composition_terminate():
    loop = {"allOf": [{"$ref": "#/components/schemas/A"}, _obj("order_id")]}
    rule = _one("/x", "post", requestBody=_json(loop), components={"A": loop})
    assert rule.object_refs == [_ref("order", "body", "order_id")]
    deep = _obj("order_id")
    for _ in range(200):
        deep = {"allOf": [deep]}
    assert _one("/x", "post", requestBody=_json(deep)).object_refs == [_ref("order", "body", "order_id")]


@pytest.mark.parametrize("path", ["/orders/{id}", "/orders/{orderId}", "/a/{order_id}/b/{ref}"])
def test_unrecognised_path_parameter_is_sensitive(path):
    assert _one(path).sensitivity == "sensitive"


def test_unsecured_admin_get_is_never_public_read():
    rule = _one("/admin/users", security=[])
    assert (rule.public, rule.sensitivity, rule.roles) == (True, "sensitive", [])


@pytest.mark.parametrize("data", [
    b'{"paths": {"/a": {"get": {"parameters": 5}}}}',
    b'{"paths": {"/a": {"get": {"parameters": {"in": "query", "name": "order_id"}}}}}',
    b'{"paths": {"/a": {"parameters": "x", "get": {}}}}',
    b'{"paths": {"/a": {"get": {"responses": [1]}}}}',
    b"paths:\n  /a:\n    post:\n      requestBody: {content: {application/json: {schema: {properties: {1: {}}}}}}\n",
    b'{"paths": {"/a": {"post": {"requestBody": {"content": {"application/json": {"schema": {"allOf": 5}}}}}}}}',
    b'{"paths": {"/a": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": [1]}}}}}}}}',
])
def test_malformed_shapes_raise_spec_error(data):
    with pytest.raises(SpecError):
        draft(load_spec(data))


@pytest.mark.parametrize("data", [
    b"[" * 200_000,
    b'{"paths": ' * 100_000,
    b"paths: {}\nx: !!bool nope\n",
    b"paths: {}\nx: !!timestamp nope\n",
])
def test_deeply_nested_and_bad_tags_raise_spec_error(data):
    with pytest.raises(SpecError):
        load_spec(data)
