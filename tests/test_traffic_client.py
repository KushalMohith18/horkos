import httpx
import pytest

from traffic.client import ApiError, check, session_cookie
from traffic.normal import ID_LIKE


def test_check_returns_json_and_reports_only_label_and_status():
    assert check(httpx.Response(200, json={"a": 1}), "GET /x") == {"a": 1}
    assert check(httpx.Response(204), "DELETE /x") is None
    with pytest.raises(ApiError) as err:
        check(httpx.Response(401, json={"access_token": "secret-value"}), "POST /auth/otp")
    assert str(err.value) == "POST /auth/otp -> 401"
    assert "secret-value" not in str(err.value)


def test_session_cookie_is_taken_from_set_cookie_without_attributes():
    response = httpx.Response(200, headers=[
        ("set-cookie", "other=1; Path=/"),
        ("set-cookie", "horkos_session=abc123; HttpOnly; Secure; SameSite=Strict; Path=/"),
    ])
    assert session_cookie(response) == "horkos_session=abc123"
    with pytest.raises(ApiError):
        session_cookie(httpx.Response(200))


def test_object_ids_are_replaced_so_counters_stay_bounded():
    path = "/admin/users/u-acme-c1/role"
    assert ID_LIKE.sub("/{id}", path) == "/admin/users/{id}/role"
    assert ID_LIKE.sub("/{id}", "/orders/ord-1001") == "/orders/{id}"
    assert ID_LIKE.sub("/{id}", "/me/address") == "/me/address"
