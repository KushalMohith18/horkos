"""Redis primary failover (#206): Sentinels monitor and announce the Redis containers by fixed IP address.

QA (main 08fa2ff): after `docker compose stop redis` the Sentinels logged 'Failed to resolve hostname redis' and never
promoted the replica, because Docker drops the name of a stopped container. A fixed address does not depend on DNS.
Static checks only, in process, no Docker. The live stop-and-promote run belongs to QA.
"""
import ipaddress
import re
from pathlib import Path

import pytest
import yaml
from cryptography import x509

from common import init_secrets

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
SENTINEL_CONF = (ROOT / "deploy" / "redis" / "sentinel.conf").read_text(encoding="utf-8")


def _internal_subnet() -> ipaddress.IPv4Network:
    return ipaddress.ip_network(COMPOSE["networks"]["internal"]["ipam"]["config"][0]["subnet"])


def _fixed_ip(service: str) -> ipaddress.IPv4Address:
    """The service's pinned address on the internal network. It must be in the subnet and outside Docker's dynamic range."""
    networks = SERVICES[service].get("networks") or {}
    cfg = networks.get("internal") if isinstance(networks, dict) else None
    assert cfg and "ipv4_address" in cfg, f"{service} needs a fixed ipv4_address on the internal network"
    address = ipaddress.ip_address(cfg["ipv4_address"])
    assert address in _internal_subnet(), f"{service} address {address} is outside the internal subnet"
    dynamic_start = ipaddress.ip_address("198.18.250.128")   # ip_range of the internal network starts here (docker-compose.yml)
    assert address < dynamic_start, f"{service} address {address} sits in Docker's dynamic range"
    return address


def _as_fixed_ip(text: str, what: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        pytest.fail(f"{what} is '{text}', a host name; Docker drops it when the container stops (#206)")


def _command(service: str) -> str:
    return " ".join(SERVICES[service]["command"]) if isinstance(SERVICES[service]["command"], list) else SERVICES[service]["command"]


def test_sentinel_monitors_primary_by_fixed_address():
    match = re.search(r"^\s*sentinel\s+monitor\s+horkos-primary\s+(\S+)\s+6379\s", SENTINEL_CONF, re.M)
    assert match, "deploy/redis/sentinel.conf has no 'sentinel monitor horkos-primary' line"
    monitored = _as_fixed_ip(match.group(1), "sentinel monitor target")
    assert monitored == _fixed_ip("redis")


def test_replica_follows_and_announces_fixed_addresses():
    replicaof = re.search(r"--replicaof\s+(\S+)\s+6379", _command("redis_replica"))
    assert replicaof, "redis_replica must start with --replicaof <address> 6379"
    assert _as_fixed_ip(replicaof.group(1), "--replicaof target") == _fixed_ip("redis")

    for service in ("redis", "redis_replica"):
        announce = re.search(r"--replica-announce-ip\s+(\S+)", _command(service))
        assert announce, f"{service} must announce a fixed address"
        assert _as_fixed_ip(announce.group(1), f"{service} announce address") == _fixed_ip(service)


def test_redis_certificate_covers_the_fixed_addresses(tmp_path):
    """Sentinel and the replica dial the primary by IP, so TLS verification needs IP entries in the certificate."""
    init_secrets.main(tmp_path)
    cert = x509.load_pem_x509_certificate((tmp_path / "redis" / "tls_cert.pem").read_bytes())
    san_ips = set(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
        x509.IPAddress))
    for service in ("redis", "redis_replica"):
        assert _fixed_ip(service) in san_ips, f"redis certificate has no IP entry for {service}"
