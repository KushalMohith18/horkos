"""The sealed runner reads mode from the admin API.

Live half (HORKOS_LIVE=1, compose up, setup run with --mode block) closes the compose part of #109. Reads mode and
all_approved through the dashboard session, the same path `python -m traffic.sealed` uses before any case runs.
The in-process test below runs without docker: it fakes the dashboard session and checks the parsing and fail-closed path.
"""
import pytest

from traffic.holdout import run


class _Resp:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body

    def json(self):
        return self._body


class _Dash:
    def __init__(self, status, body, paths):
        self._status, self._body, self._paths = status, body, paths

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, path):
        self._paths.append(path)
        return _Resp(self._status, self._body)


def test_read_modes_parses_settings_and_fails_closed(monkeypatch):
    monkeypatch.delenv("HORKOS_GATEWAY_URL", raising=False)
    paths = []
    monkeypatch.setattr(run, "dashboard_login", lambda user: _Dash(200, {"mode": "block", "all_approved": True}, paths))
    modes = run.read_modes()
    assert set(modes.values()) == {("block", True)}
    assert set(paths) == {"/settings"}

    monkeypatch.setattr(run, "dashboard_login", lambda user: _Dash(401, None, paths))
    with pytest.raises(RuntimeError):
        run.read_modes()


@pytest.mark.live
def test_sealed_runner_reads_block_mode_from_admin_api_on_live_stack():
    modes = run.read_modes()
    assert modes, "no company read"
    assert set(modes.values()) == {("block", True)}, modes
