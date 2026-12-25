"""Ticket #53 review round 1: record_writer must reach external alert webhooks in the shipped stack.

Static checks on docker-compose.yml only (no Docker run, no ports).
"""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
NETWORKS = COMPOSE["networks"]


def _nets(name: str) -> list:
    return list(SERVICES[name].get("networks") or [])


def test_record_writer_has_a_non_internal_network_for_alert_webhooks():
    outward = [n for n in _nets("record_writer") if not (NETWORKS.get(n) or {}).get("internal")]
    assert outward, "record_writer needs a non-internal network to send alerts"


def test_record_writer_does_not_share_the_public_edge_network():
    assert "edge" not in _nets("record_writer")


def test_outward_network_is_joined_by_record_writer_only():
    outward = {n for n, cfg in NETWORKS.items() if not (cfg or {}).get("internal")} - {"edge"}
    assert outward == {"alerts"}
    for name in SERVICES:
        if name == "record_writer":
            continue
        assert not (set(_nets(name)) & outward), f"{name} must not join the alerts network"


def test_record_writer_keeps_its_internal_network_for_redis_and_postgres():
    assert "internal" in _nets("record_writer")
