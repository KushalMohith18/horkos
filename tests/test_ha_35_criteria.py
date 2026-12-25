"""PostgreSQL standby (#35) success criteria checked in process: the Patroni DCS settings, pg_hba and the
entry point that clients use after a failover. No Docker and no live database. Live failover (stop the primary,
promote the standby, no committed row lost, old primary read-only on rejoin) is tested by QA.
"""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PATRONI = (ROOT / "deploy" / "postgres" / "patroni.sh").read_text(encoding="utf-8")
SERVICES = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]


def _patroni_yaml() -> dict:
    # The heredoc is the file Patroni reads; shell variables are replaced by placeholders so the YAML parses.
    body = PATRONI.split("<<YAML\n", 1)[1].split("\nYAML", 1)[0]
    body = re.sub(r"\$\{?\w+\}?", "x", body)
    return yaml.safe_load(body)


def _env(name: str) -> dict:
    env = SERVICES[name].get("environment") or {}
    if isinstance(env, list):
        env = dict(item.split("=", 1) for item in env)
    return env


def test_patroni_dcs_is_strict_synchronous_with_no_lagging_failover():
    # Writes stop when no standby is in sync, and a lagging standby is never promoted: no committed row is lost.
    dcs = _patroni_yaml()["bootstrap"]["dcs"]
    assert dcs["synchronous_mode"] is True
    assert dcs["synchronous_mode_strict"] is True
    assert dcs["maximum_lag_on_failover"] == 0
    assert dcs["postgresql"]["parameters"]["synchronous_commit"] == "on"


def test_old_primary_rejoins_through_pg_rewind_and_is_not_trusted_as_primary():
    # Patroni demotes the old primary and rebuilds it from the new one; it returns as a standby, never a writer.
    cfg = _patroni_yaml()
    assert cfg["bootstrap"]["dcs"]["postgresql"]["use_pg_rewind"] is True
    assert "rewind" in cfg["postgresql"]["authentication"]


def test_pg_hba_allows_only_peer_locally_and_scram_over_tls():
    rules = _patroni_yaml()["bootstrap"]["pg_hba"]
    for rule in rules:
        fields = rule.split()
        assert fields[0] in ("local", "hostssl"), f"unencrypted or trust rule: {rule}"
        assert "trust" not in fields, rule
        if fields[0] == "hostssl":
            assert fields[-1] == "scram-sha-256", rule


def test_patroni_script_never_prints_the_passwords():
    # Only the owner-only config file may hold the passwords; no echo, printf or set -x may show them.
    secret_vars = ("$sup", "$rep", "$api", "${sup}", "${rep}", "${api}")
    for line in PATRONI.splitlines():
        if re.match(r"\s*(echo|printf|cat|set -x)\b", line) and "> \"$cfg\"" not in line:
            assert not any(v in line for v in secret_vars), line
    assert "umask 077" in PATRONI and "set -x" not in PATRONI


def test_gateway_and_admin_list_both_nodes_so_a_failover_needs_no_restart():
    # Clients take the node that accepts writes; a single hard-coded host would break after failover.
    for name in ("gateway", "admin"):
        hosts = _env(name)["PGHOST"].split(",")
        assert set(hosts) == {"postgres", "postgres_standby"}, f"{name} PGHOST={hosts}"
        assert all(h in SERVICES for h in hosts), name


def test_postgres_nodes_publish_no_host_ports():
    # Only the internal network reaches PostgreSQL; a published port would expose the superuser login.
    for name in ("postgres", "postgres_standby"):
        assert not SERVICES[name].get("ports"), f"{name} publishes a port"
