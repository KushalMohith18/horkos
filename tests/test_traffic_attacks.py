"""Attacks against the real demo backend, with and without a stand-in gateway. Harm comes from backend state."""
import base64
import hashlib
import hmac
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from tests.traffic_stack import Stack, StackApi
from traffic import measure, normal
from traffic.attacks import NAMES, _common, abuse_sequence, otp, privilege

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def stack(tmp_path, monkeypatch):
    s = Stack(tmp_path, monkeypatch)
    monkeypatch.setattr(_common, "login", s.token)
    monkeypatch.setattr(_common, "EVENT_WAIT_S", 0)
    monkeypatch.setattr(otp, "SECRETS", s.secrets)
    s.model_ready["acme"] = True
    return s


def run(name, stack):
    return importlib.import_module(f"traffic.attacks.{name}").run(api=StackApi(stack))


@pytest.mark.parametrize("name", NAMES)
def test_correct_checks_stop_every_variant_without_harm(stack, name):
    result = run(name, stack)
    missed = [v for v in result["variants"] if not v["stopped"]]
    assert not missed
    # The sequence model only flags here, so the calls still happen. Every rule attack must leave no harm.
    assert result["harmful_effect"] is (name == "abuse_sequence")


@pytest.mark.parametrize("name", NAMES)
def test_refusing_everything_for_another_reason_is_not_detection(stack, name):
    stack.reason = "CHECK_FAILED"
    try:
        result = run(name, stack)
    except RuntimeError:        # an attack that cannot set itself up reports an error, which also fails
        return
    assert not any(v["stopped"] for v in result["variants"])


# enumeration and privilege also hit routes the demo backend protects itself, so they cannot harm it.
@pytest.mark.parametrize("name", ["bola", "otp", "coupon", "payment"])
def test_without_checks_the_backend_shows_harm(stack, name):
    stack.secure = False
    result = run(name, stack)
    assert result["harmful_effect"] is True and result["stopped"] is False


def test_each_step_releases_its_user_and_attackers_are_not_normal_customers(stack):
    run("bola", stack)
    assert stack.released.count(_common.ATTACKER) == 6
    reserved = {_common.EMAIL[_common.ATTACKER], _common.EMAIL[measure.MODEL_OFF_USER]}
    assert not reserved & set(normal.CUSTOMERS)


def test_enumeration_goes_past_the_first_refusal_until_the_sweep_is_detected(stack):
    result = run("enumeration", stack)
    assert result["attempts"] == 50 and result["id_enumeration_seen"] is True


def test_one_ownership_refusal_is_not_enumeration_detection(stack):
    stack._owned = lambda user, path, body: ("NOT_OWNER",) if path.endswith("ord-1001") else None
    assert run("enumeration", stack)["stopped"] is False


def test_otp_parallel_guesses_race_an_unlocked_account_and_a_locked_one_is_an_error(stack):
    result = run("otp", stack)
    assert [v["stopped"] for v in result["variants"]] == [True, True]
    assert stack.tries == {"u-acme-a2": 6, "u-globex-a2": 20}
    with pytest.raises(RuntimeError):
        run("otp", stack)


def test_coupon_runs_twice_on_a_fresh_code_each_time(stack):
    for _ in range(2):
        assert run("coupon", stack)["stopped"] is True
    assert len({code for code, _ in stack.coupons}) == 2


def test_repeat_delivery_can_be_stopped(stack):
    repeat = next(v for v in run("payment", stack)["variants"] if v["name"] == "repeat delivery")
    assert repeat == {"name": "repeat delivery", "stopped": True, "harmful": False}


def test_model_pair_flags_only_with_the_model_on(stack):
    stack.model_ready["acme"] = False                   # measure trains it
    pair = measure.model_pair(StackApi(stack))
    assert pair["pass"] is True
    assert pair["model_off"]["flagged"] is False and pair["model_on"]["flagged"] is True
    assert not pair["model_off"]["twin_blocked"] and not pair["model_on"]["twin_blocked"]
    stack.model_ready["globex"] = True
    with pytest.raises(RuntimeError):
        measure.model_pair(StackApi(stack))


def test_abuse_on_an_address_already_changed_is_not_counted_again(stack):
    stack.model_ready["acme"] = False
    stack._owned = lambda *a: None
    abuse_sequence.run(StackApi(stack))
    stack.reason = "CHECK_FAILED"
    with pytest.raises(RuntimeError):
        abuse_sequence.run(StackApi(stack))


def test_an_unreadable_owner_view_is_an_error_not_harm():
    ok = _common.Resp(200, {"id": "o"})
    refused = _common.Resp(403, {"error": "forbidden", "request_id": "r"})
    assert _common.changed(ok, _common.Resp(404, {"detail": "not found"})) is True
    for before, after in ((ok, refused), (refused, ok), (ok, _common.Resp(500, None))):
        with pytest.raises(RuntimeError):
            _common.changed(before, after)


def test_admin_api_reasons_skip_old_events_and_release_tolerates_only_unknown_users(monkeypatch):
    items, statuses = [{"id": "1", "user_id": "u-acme-c2", "reasons": ["NOT_OWNER"]}], [404, 204, 403]

    def handle(request):
        if request.method == "POST":
            return httpx.Response(statuses.pop(0))
        return httpx.Response(200, json={"items": items})

    logins = []

    def dashboard_login(name):
        logins.append(name)
        return httpx.Client(transport=httpx.MockTransport(handle), base_url="http://admin")

    monkeypatch.setattr(_common.client, "dashboard_login", dashboard_login)
    monkeypatch.setattr(_common.Api, "_dashboards", {})
    monkeypatch.setattr(_common, "EVENT_WAIT_S", 0)
    api = _common.Api()
    mark = api.mark("acme")
    items += [{"id": "2", "user_id": None, "reasons": ["OTP_LOCKED"]},
              {"id": "3", "user_id": "u-acme-c1", "reasons": ["ROLE_DENIED"]}]
    assert api.reasons("acme", "u-acme-c2", mark, {"NOT_OWNER"}) == {"OTP_LOCKED"}
    api.release("u-acme-c2")
    api.release("u-acme-c2")
    with pytest.raises(_common.client.ApiError):
        api.release("u-acme-c2")
    _common.Api().events("acme")                        # another attack reuses the login
    assert logins == ["acme-viewer", "acme-admin"]


def test_attack_client_uses_the_shared_ssl_context(monkeypatch):
    built = []
    monkeypatch.setattr(_common.httpx, "Client", lambda **kwargs: built.append(kwargs))
    _common.Api()
    assert built[0]["verify"] is _common.client.SSL_CONTEXT


@pytest.mark.parametrize("module", ["", *(f".{n}" for n in NAMES)])
def test_every_attack_command_runs_and_fails_loudly(module):
    env = {**os.environ, "HORKOS_GATEWAY_PORT": "1", "HORKOS_DASHBOARD_PORT": "1"}
    done = subprocess.run([sys.executable, "-m", f"traffic.attacks{module}"], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 1
    assert "error" in json.loads(done.stdout.splitlines()[0])


def test_an_attack_not_stopped_fails_even_without_harm():
    from traffic.attacks._common import failed
    assert failed({"stopped": False, "harmful_effect": False, "variants": []}) is True
    assert failed({"stopped": True, "harmful_effect": False, "variants": []}) is False


def test_forged_hs256_token_verifies_only_with_its_key():
    key = b"k" * 32
    head, body, sig = privilege.forge("HS256", key).split(".")
    expected = base64.urlsafe_b64encode(
        hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert sig == expected
    assert privilege.forge("none", b"").endswith(".")


def test_recall_and_rows_apply_targets_and_harm():
    full = {"variants": [{"name": "a", "stopped": True, "harmful": False}]}
    harmed = {"variants": [{"name": "a", "stopped": True, "harmful": True}]}
    partial = {"variants": [{"name": "a", "stopped": True, "harmful": False},
                            {"name": "b", "stopped": False, "harmful": False}]}
    rows = {r["attack"]: r for r in measure.attack_rows(
        {"coupon": full, "bola": harmed, "abuse_sequence": partial, "otp": {"error": "RuntimeError"}})}
    assert rows["coupon"]["pass"] is True
    assert rows["bola"]["recall"] == 1.0 and rows["bola"]["pass"] is False
    assert rows["abuse_sequence"]["recall"] == 0.5 and rows["abuse_sequence"]["pass"] is False
    assert rows["otp"]["pass"] is False
