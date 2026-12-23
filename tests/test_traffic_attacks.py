"""Attack scripts judge harm from backend state, not from the attacker's response. Tested with in-memory backends."""
import base64
import hashlib
import hmac

from traffic.attacks import _common
from traffic.attacks import bola, enumeration, privilege
from traffic.attacks._common import Api, Resp
from traffic import measure


class FakeApi(Api):
    def __init__(self, handler):
        super().__init__(base_url="http://fake.invalid")
        self.handler = handler

    def _send(self, method, path, token, json, headers):
        return self.handler(method, path, json)


def _store():
    return {
        "ord-1003": {"id": "ord-1003", "owner": "u-acme-c2", "status": "confirmed",
                     "items": [{"product_id": "p-2", "qty": 1}], "total": 2500},
        "ord-1004": {"id": "ord-1004", "owner": "u-acme-c2", "status": "confirmed",
                     "items": [{"product_id": "p-1", "qty": 1}], "total": 500},
        "ord-1005": {"id": "ord-1005", "owner": "u-globex-c1", "status": "confirmed",
                     "items": [], "total": 0},
    }


def _insecure(store):
    def handle(method, path, body):
        oid = path.rsplit("/", 1)[-1]
        if oid not in store:
            return Resp(404, {"detail": "not found"})
        if method == "GET":
            return Resp(200, dict(store[oid]))
        if method == "PATCH":
            store[oid]["items"] = body["items"]
            return Resp(200, dict(store[oid]))
        if method == "DELETE":
            del store[oid]
            return Resp(204, None)
        return Resp(400, {})
    return handle


def _secure(_store):
    return lambda method, path, body: Resp(403, {"error": "NOT_OWNER", "request_id": "r"})


def _with_tokens(monkeypatch):
    monkeypatch.setattr(_common, "login", lambda email: "tok-" + email)


def test_bola_detects_harm_when_backend_has_no_owner_check(monkeypatch):
    _with_tokens(monkeypatch)
    result = bola.run(api=FakeApi(_insecure(_store())))
    harm = {v["name"]: v["harmful"] for v in result["variants"]}
    assert harm["read same company"] and harm["read other company"]
    assert harm["change victim order via flawed route"] and harm["delete victim order via flawed route"]
    assert result["harmful_effect"] is True


def test_bola_counts_no_harm_when_gateway_refuses_everything(monkeypatch):
    _with_tokens(monkeypatch)
    result = bola.run(api=FakeApi(_secure(_store())))
    assert result["stopped"] is True
    assert result["harmful_effect"] is False


def test_enumeration_stops_on_refusal(monkeypatch):
    _with_tokens(monkeypatch)
    result = enumeration.run(api=FakeApi(_secure(_store())))
    assert result["stopped"] is True and result["attempts"] == 1 and result["harmful_effect"] is False


def test_enumeration_flags_foreign_order(monkeypatch):
    _with_tokens(monkeypatch)
    store = _store()
    result = enumeration.run(api=FakeApi(_insecure(store)))
    assert result["harmful_effect"] is True and result["stopped"] is False


def test_forged_hs256_token_verifies_only_with_its_key():
    key = b"k" * 32
    token = privilege.forge("HS256", key)
    head, body, sig = token.split(".")
    expected = base64.urlsafe_b64encode(
        hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert sig == expected


def test_alg_none_token_has_empty_signature():
    assert privilege.forge("none", b"").endswith(".")


def test_recall_and_rows_apply_targets():
    full = {"variants": [{"name": "a", "stopped": True, "harmful": False}]}
    partial = {"variants": [{"name": "a", "stopped": True, "harmful": False},
                            {"name": "b", "stopped": False, "harmful": True}]}
    rows = {r["attack"]: r for r in measure.attack_rows({"coupon": full, "abuse_sequence": partial,
                                                         "payment": partial})}
    assert rows["coupon"]["pass"] is True
    assert rows["abuse_sequence"]["recall"] == 0.5 and rows["abuse_sequence"]["pass"] is False
    assert rows["payment"]["pass"] is False
