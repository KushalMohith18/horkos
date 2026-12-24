"""#48 false-block rule, checked in process: how normal.simulate turns each session outcome into a flag.

The false-block share is only as good as these flags: a gateway refusal must count as a block, a backend
failure or transport error must not, and dashboard sessions must carry no flag. No Docker, no compose ports.
"""
import contextlib

import httpx
import pytest

from traffic import normal
from traffic.client import ApiError

SESSIONS = 300
SEED = 7


def _no_wait():
    return normal.Pacer(clock=lambda: 0.0, sleep=lambda s: None)


@pytest.fixture
def scripted(monkeypatch):
    """Customer and admin sessions raise `box["outcome"]` when set; dashboard sessions are counted separately."""
    box = {"outcome": None, "dashboard": 0}

    def session(rng, st, email):
        if box["outcome"] is not None:
            raise box["outcome"]

    def admin(st, email):
        if box["outcome"] is not None:
            raise box["outcome"]

    def dashboard(rng, st, dash):
        box["dashboard"] += 1

    monkeypatch.setattr(normal, "customer_session", session)
    monkeypatch.setattr(normal, "admin_session", admin)
    monkeypatch.setattr(normal, "dashboard_session", dashboard)
    monkeypatch.setattr(normal, "dashboard_login", lambda username: contextlib.nullcontext(None))
    return box


def test_clean_sessions_are_flagged_as_completed(scripted):
    st, flags = normal.simulate(sessions=SESSIONS, seed=SEED, pacer=_no_wait())
    assert flags and all(f is False for f in flags)
    assert st.aborted == 0


def test_gateway_refusal_counts_as_a_block(scripted):
    scripted["outcome"] = normal.JourneyAbort("checkout", refused=True)
    _, flags = normal.simulate(sessions=SESSIONS, seed=SEED, pacer=_no_wait())
    assert flags and all(f is True for f in flags)


def test_backend_failure_is_not_a_block(scripted):
    scripted["outcome"] = ApiError("checkout", 500, refused=False)
    st, flags = normal.simulate(sessions=SESSIONS, seed=SEED, pacer=_no_wait())
    assert flags and all(f is None for f in flags)
    assert st.unexpected["checkout -> 500"] == len(flags)


def test_transport_error_is_not_a_block(scripted):
    scripted["outcome"] = httpx.ConnectError("refused connection")
    st, flags = normal.simulate(sessions=SESSIONS, seed=SEED, pacer=_no_wait())
    assert flags and all(f is None for f in flags)
    assert st.unexpected["transport error"] == len(flags)


def test_dashboard_sessions_carry_no_flag(scripted):
    _, flags = normal.simulate(sessions=SESSIONS, seed=SEED, pacer=_no_wait())
    assert scripted["dashboard"], "seed must produce at least one dashboard session"
    assert len(flags) + scripted["dashboard"] == SESSIONS
