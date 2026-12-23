"""OpenAPI -> access table rows (common.rules.Rule), and the diff between two specifications.

Drafted rows are never approved. Remote $ref and oversize input are rejected before any row is built.
"""
import json
import re

import yaml

from common.rules import Creates, ObjectRef, Rule

MAX_BYTES = 1024 * 1024
METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")
OBJECT_TYPES = {"user", "order", "invoice", "account", "card", "payment"}
COLLECTIONS = {"users": "user", "orders": "order", "invoices": "invoice", "accounts": "account", "cards": "card"}
FLOWS = {"/auth/login": "login", "/auth/otp": "otp", "/auth/otp/resend": "otp_resend", "/coupons/apply": "coupon",
         "/checkout": "checkout", "/webhooks/payment": "payment_webhook"}
CREATES = {("POST", "/orders"): ("order", "id"), ("POST", "/checkout"): ("payment", "payment_id")}


class SpecError(ValueError):
    pass


def load_spec(data: bytes) -> dict:
    if len(data) > MAX_BYTES:
        raise SpecError("specification is larger than 1 MB")
    try:
        spec = json.loads(data)
    except (ValueError, RecursionError):
        try:
            spec = yaml.safe_load(data)
        except (yaml.YAMLError, ValueError, RecursionError) as exc:
            raise SpecError("specification is neither valid JSON nor YAML") from exc
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise SpecError("specification must have paths")
    _check_refs(spec)
    return spec


def _check_refs(root) -> None:
    """Only local refs are allowed. Walks iteratively with a seen-set so YAML aliases cannot loop."""
    seen, stack = set(), [root]
    while stack:
        node = stack.pop()
        if not isinstance(node, (dict, list)) or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, list):
            stack.extend(node)
            continue
        if "$ref" in node and not (isinstance(node["$ref"], str) and node["$ref"].startswith("#/")):
            raise SpecError("only local $ref (starting with #/) is allowed")
        stack.extend(node.values())


def _resolve(spec: dict, node) -> dict:
    """Follows local $ref chains (bounded). Anything missing resolves to an empty dict."""
    for _ in range(10):
        if not (isinstance(node, dict) and isinstance(node.get("$ref"), str)):
            break
        cur = spec
        for part in node["$ref"][2:].split("/"):
            cur = cur.get(part.replace("~1", "/").replace("~0", "~")) if isinstance(cur, dict) else None
        node = cur
    return node if isinstance(node, dict) else {}


def _props(spec: dict, schema) -> dict:
    props = _resolve(spec, schema).get("properties")
    return props if isinstance(props, dict) else {}


def _json_schema(spec: dict, node):
    content = _resolve(spec, node).get("content")
    media = content.get("application/json") if isinstance(content, dict) else None
    return media.get("schema") if isinstance(media, dict) else None


def _obj_type(name: str):
    """'order_id' -> 'order' when it is one of the object types, else None."""
    if name.endswith("_id") and name[:-3] in OBJECT_TYPES:
        return name[:-3]
    return None


def _operations(spec: dict):
    for path, item in spec["paths"].items():
        if not isinstance(path, str):
            raise SpecError("path keys must be strings")
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method in METHODS and isinstance(op, dict):
                yield method.upper(), path, op


def _refs(spec: dict, method: str, path: str, op: dict, body_schema) -> list[ObjectRef]:
    refs = []
    for name in re.findall(r"{([^}]+)}", path):
        if _obj_type(name):
            refs.append(ObjectRef(type=_obj_type(name), location="path", name=name))
    for param in op.get("parameters") or []:
        param = _resolve(spec, param)
        if param.get("in") == "query" and isinstance(param.get("name"), str) and _obj_type(param["name"]):
            refs.append(ObjectRef(type=_obj_type(param["name"]), location="query", name=param["name"]))
    for name in _props(spec, body_schema):
        if _obj_type(name):
            refs.append(ObjectRef(type=_obj_type(name), location="body", name=name))
    if method == "GET":
        responses = op.get("responses") or {}
        ok = responses.get("200") or responses.get(200)
        schema = _json_schema(spec, ok)
        props = _props(spec, schema)
        segment = path.rsplit("/", 1)[-1]
        if segment in COLLECTIONS and "id" in _props(spec, _resolve(spec, props.get("items")).get("items")):
            refs.append(ObjectRef(type=COLLECTIONS[segment], location="response", name="items[].id"))
        for name in props:
            if _obj_type(name):
                refs.append(ObjectRef(type=_obj_type(name), location="response", name=name))
    return refs


def _flow(path: str):
    if path in FLOWS:
        return FLOWS[path]
    return "confirm" if path.endswith("/confirm") else None


def draft(spec: dict) -> list[Rule]:
    rules = []
    for method, path, op in _operations(spec):
        public = not op.get("security", spec.get("security"))
        flow = _flow(path)
        admin = "/admin/" in path
        roles = [] if public else (["admin"] if admin else ["customer", "admin"])
        body_schema = _json_schema(spec, op.get("requestBody"))
        refs = _refs(spec, method, path, op, body_schema)
        if public and method == "GET" and not refs and not path.startswith("/test/"):
            sensitivity = "public_read"
        elif method != "GET" or flow or admin or path.startswith("/test/"):
            sensitivity = "sensitive"
        else:
            sensitivity = "normal"
        creates = None
        if flow == "confirm":
            creates = Creates(type="invoice", response_field="invoice_id")
        elif (method, path) in CREATES:
            creates_type, field = CREATES[(method, path)]
            creates = Creates(type=creates_type, response_field=field)
        rules.append(Rule(operation=f"{method} {path}", method=method, path=path, public=public, flow=flow,
                          roles=roles, sensitivity=sensitivity, object_refs=refs, creates=creates,
                          admin_any_object=admin))
    return rules


def diff(old: dict, new: dict) -> dict:
    """Compares two specifications by their drafted rows. Lists operation names."""
    before = {r.operation: r.model_dump() for r in draft(old)}
    after = {r.operation: r.model_dump() for r in draft(new)}
    return {
        "added": sorted(after.keys() - before.keys()),
        "changed": sorted(op for op in after.keys() & before.keys() if after[op] != before[op]),
        "removed": sorted(before.keys() - after.keys()),
    }
