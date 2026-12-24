"""OpenAPI -> access table rows (common.rules.Rule), and the diff between two specifications.

Drafted rows are never approved. Remote $ref and oversize input are rejected before any row is built.
"""
import json
import re
from typing import get_args

import yaml

from common.rules import Creates, Flow, ObjectRef, Rule

MAX_BYTES = 1024 * 1024
METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")
OBJECT_TYPES = {"user", "order", "invoice", "account", "card", "payment"}
COLLECTIONS = {"users": "user", "orders": "order", "invoices": "invoice", "accounts": "account", "cards": "card"}
FLOWS = {"/auth/login": "login", "/auth/otp": "otp", "/auth/otp/resend": "otp_resend", "/coupons/apply": "coupon",
         "/checkout": "checkout", "/webhooks/payment": "payment_webhook"}
CREATES = {("POST", "/orders"): ("order", "id"), ("POST", "/checkout"): ("payment", "payment_id")}


class SpecError(ValueError):
    pass


class _Loader(yaml.SafeLoader):
    """An alias repeats a node without repeating its bytes: a small file could expand to gigabytes when stored."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise SpecError("YAML aliases are not allowed")
        return super().compose_node(parent, index)


def load_spec(data: bytes) -> dict:
    if len(data) > MAX_BYTES:
        raise SpecError("specification is larger than 1 MB")
    try:
        spec = json.loads(data)
    except (ValueError, RecursionError):
        try:
            spec = yaml.load(data, Loader=_Loader)  # a SafeLoader subclass
        except SpecError:
            raise
        except Exception as exc:  # bad tags raise KeyError, AttributeError and others, not only YAMLError
            raise SpecError("specification is neither valid JSON nor YAML") from exc
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise SpecError("specification must have paths")
    _check_refs(spec)
    try:  # the stored and published copy is JSON: anything that cannot be serialised is refused here, not as a 500
        json.dumps(spec, default=str)
    except (TypeError, ValueError, RecursionError) as exc:
        raise SpecError("specification cannot be stored") from exc
    return spec


def _check_refs(root) -> None:
    """Only local refs and string keys. The parsed spec is a tree (aliases are refused), so this walk ends."""
    stack = [root]
    while stack:
        node = stack.pop()
        if not isinstance(node, (dict, list)):
            continue
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not all(isinstance(key, str) for key in node):
            raise SpecError("object keys must be strings")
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


def _json_schema(spec: dict, node):
    content = _resolve(spec, node).get("content")
    media = content.get("application/json") if isinstance(content, dict) else None
    return media.get("schema") if isinstance(media, dict) else None


def _typed(value, kind: type, what: str):
    """A missing value is empty. A wrong shape rejects the specification instead of silently drafting no refs."""
    if value is None:
        return kind()
    if not isinstance(value, kind):
        raise SpecError(f"{what} has the wrong type")
    return value


def _branches(spec: dict, schema):
    """The schema and every allOf/oneOf/anyOf member. Iterative with a seen-set, so cycles and depth are safe."""
    seen, stack = set(), [schema]
    while stack:
        node = _resolve(spec, stack.pop())
        if id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        for key in ("anyOf", "oneOf", "allOf"):
            stack.extend(reversed(_typed(node.get(key), list, key)))


def _props(spec: dict, schema):
    """(name, subschema) pairs of an object schema, composed members included."""
    for node in _branches(spec, schema):
        for name, sub in _typed(node.get("properties"), dict, "properties").items():
            if not isinstance(name, str):
                raise SpecError("property names must be strings")
            yield name, sub


def _items(spec: dict, schema):
    """Item schemas of an array schema, composed members included."""
    return [node["items"] for node in _branches(spec, schema) if "items" in node]


def _fields(spec: dict, schema):
    """(prefix, name, subschema): object fields, and the item fields of a top-level array ("[].")."""
    for name, sub in _props(spec, schema):
        yield "", name, sub
    for item in _items(spec, schema):
        for name, sub in _props(spec, item):
            yield "[].", name, sub


def _obj_type(name: str, names=None):
    """'order_id' -> 'order' when it is one of the object types, else None. The built-in types win over `names`,
    so an existing record type cannot be dropped. `names` maps other ID names to a record type, or None (unowned)."""
    if name.endswith("_id") and name[:-3] in OBJECT_TYPES:
        return name[:-3]
    return (names or {}).get(name)


def _covered(name: str, names) -> bool:
    """A mapped ID name (to a type or unowned) or a built-in one. Anything else is unresolved."""
    return name in (names or {}) or _obj_type(name) is not None


def _operations(spec: dict):
    for path, item in spec["paths"].items():
        if not isinstance(path, str):
            raise SpecError("path keys must be strings")
        if not isinstance(item, dict):
            continue
        names = re.findall(r"{([^}]+)}", path)
        if len(set(names)) != len(names):  # the gateway compiles each path with named groups, so a repeat cannot compile
            raise SpecError("a path may not repeat a parameter name")
        shared = _typed(item.get("parameters"), list, "parameters")
        for method, op in item.items():
            if method in METHODS and isinstance(op, dict):
                params = shared + _typed(op.get("parameters"), list, "parameters")
                yield method.upper(), path, op, params


def _refs(spec: dict, method: str, path: str, op: dict, params: list, body_schema, names) -> list[ObjectRef]:
    refs = []
    for name in re.findall(r"{([^}]+)}", path):
        if _obj_type(name, names):
            refs.append(ObjectRef(type=_obj_type(name, names), location="path", name=name))
    for param in params:
        param = _resolve(spec, param)
        if param.get("in") == "query" and isinstance(param.get("name"), str) and _obj_type(param["name"], names):
            refs.append(ObjectRef(type=_obj_type(param["name"], names), location="query", name=param["name"]))
    for prefix, name, _ in _fields(spec, body_schema):
        if _obj_type(name, names):
            refs.append(ObjectRef(type=_obj_type(name, names), location="body", name=prefix + name))
    if method == "GET":
        responses = _typed(op.get("responses"), dict, "responses")
        ok = responses.get("200") or responses.get(200)
        collection = COLLECTIONS.get(path.rsplit("/", 1)[-1])
        for prefix, name, sub in _fields(spec, _json_schema(spec, ok)):
            if collection and prefix == "[]." and name == "id":
                refs.append(ObjectRef(type=collection, location="response", name="[].id"))
            elif collection and prefix == "" and name == "items" and any(
                    key == "id" for item in _items(spec, sub) for key, _ in _props(spec, item)):
                refs.append(ObjectRef(type=collection, location="response", name="items[].id"))
            elif _obj_type(name, names):
                refs.append(ObjectRef(type=_obj_type(name, names), location="response", name=prefix + name))
    # path-level and operation-level parameters, or two composed members, may name the same ref
    return [r for i, r in enumerate(refs) if r not in refs[:i]]


def _flow(path: str, op: dict):
    """The specification may name the flow of any path (x-horkos-flow); demo paths are built in."""
    declared = op.get("x-horkos-flow")
    if declared is not None:
        if declared not in get_args(Flow):
            raise SpecError("unknown flow")
        return declared
    if path in FLOWS:
        return FLOWS[path]
    return "confirm" if path.endswith("/confirm") else None


def unresolved(spec: dict, names=None) -> dict:
    """ID names with no record type and no unowned mark: path IDs (approval is refused while any exist) and
    query or body ID fields, listed for review."""
    path_ids, fields = [], []
    for method, path, op, params in _operations(spec):
        op_name = f"{method} {path}"
        path_ids += [{"operation": op_name, "name": n} for n in re.findall(r"{([^}]+)}", path) if not _covered(n, names)]
        for param in params:
            param = _resolve(spec, param)
            name = param.get("name")
            if param.get("in") == "query" and isinstance(name, str) and name.endswith("_id") and not _covered(name, names):
                fields.append({"operation": op_name, "location": "query", "name": name})
        for prefix, name, _ in _fields(spec, _json_schema(spec, op.get("requestBody"))):
            if name.endswith("_id") and not _covered(name, names):
                fields.append({"operation": op_name, "location": "body", "name": prefix + name})
    return {"path_ids": path_ids, "fields": fields}


def draft(spec: dict, names=None) -> list[Rule]:
    """`names` maps ID names to record types (or None for unowned)."""
    rules = []
    for method, path, op, params in _operations(spec):
        public = not op.get("security", spec.get("security"))
        flow = _flow(path, op)
        admin = "/admin/" in path
        roles = [] if public else (["admin"] if admin else ["customer", "admin"])
        body_schema = _json_schema(spec, op.get("requestBody"))
        refs = _refs(spec, method, path, op, params, body_schema, names)
        # a signed-in route with a path id we cannot map to an owner ({id}, {orderId}) needs review
        unknown_id = not public and any(not _obj_type(n, names) for n in re.findall(r"{([^}]+)}", path))
        if public and method == "GET" and not refs and not admin and not path.startswith("/test/"):
            sensitivity = "public_read"
        elif method != "GET" or flow or admin or unknown_id or path.startswith("/test/"):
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
