"""Ticket #59 live criterion: the per-deployment signals_hmac secret is created at first start, readable by the gateway
only, and kept on a re-run (rotating it would flag every user once). In process, no Docker.
"""
from common import config, init_secrets


def test_signals_hmac_is_readable_by_gateway_after_init(tmp_path, monkeypatch):
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "gateway"))
    assert len(config.secret("signals_hmac")) >= 32


def test_signals_hmac_goes_only_to_gateway(tmp_path):
    init_secrets.main(tmp_path)
    assert (tmp_path / "gateway" / "signals_hmac").exists()
    for other in sorted(p.name for p in tmp_path.iterdir() if p.is_dir() and p.name != "gateway"):
        assert not (tmp_path / other / "signals_hmac").exists(), other


def test_rerun_keeps_signals_hmac(tmp_path):
    init_secrets.main(tmp_path)
    before = (tmp_path / "gateway" / "signals_hmac").read_bytes()
    init_secrets.main(tmp_path)
    assert (tmp_path / "gateway" / "signals_hmac").read_bytes() == before
