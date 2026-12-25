"""Internal network subnet must not clash with Docker's default pools or common LANs (#187).

Static checks only: no Docker, no compose run. The subnet is read from docker-compose.yml, so the test
keeps passing whichever private range the compose file pins, as long as the rest of the layout follows it.
"""
import ipaddress
import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
NGINX_LB = (ROOT / "deploy" / "lb" / "nginx.conf").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
IPAM = COMPOSE["networks"]["internal"]["ipam"]["config"][0]
SUBNET = ipaddress.ip_network(IPAM["subnet"])
EDGE_IP = ipaddress.ip_address(COMPOSE["services"]["edge"]["networks"]["internal"]["ipv4_address"])

# Docker hands out 172.17.0.0/16 to 172.31.0.0/16 and 192.168.0.0/16 by default; the rest are common LAN and VPN ranges.
CLASHING_RANGES = [
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
]
STALE_LITERAL = "172." + "31.250"  # the old pinned subnet; built here so this file does not match itself
SCANNED_SUFFIXES = {".yml", ".yaml", ".conf", ".md", ".py", ".sh", ".toml", ".txt", ".ts", ".tsx"}
SKIP_DIRS = {".git", ".wt", ".venv", "node_modules", "__pycache__"}


def test_internal_subnet_is_outside_docker_default_pools_and_common_lans():
    for clash in CLASHING_RANGES:
        assert not SUBNET.overlaps(clash), f"{SUBNET} overlaps {clash}; Docker or a LAN may already use it"


def test_internal_subnet_is_private():
    assert SUBNET.is_private, f"{SUBNET} must be a private range"


def test_edge_address_is_inside_the_subnet_the_lb_trusts():
    trusted = [x.split()[1].rstrip(";") for x in NGINX_LB.splitlines() if x.strip().startswith("set_real_ip_from")]
    assert trusted == [str(EDGE_IP)], f"load balancer must trust only the edge address, found {trusted}"
    assert EDGE_IP in SUBNET


def test_subnet_is_documented_in_readme_with_the_compose_value():
    # The ticket asks that the README says how to change the subnet; the value must match what compose pins.
    assert str(SUBNET) in README, "README must state the internal subnet from docker-compose.yml"
    assert "subnet" in README and "docker-compose.yml" in README


def test_no_stale_pinned_subnet_left_in_repo():
    hits = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            if name == Path(__file__).name or path.suffix not in SCANNED_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if STALE_LITERAL in text:
                hits.append(str(path.relative_to(ROOT)))
    assert not hits, f"old subnet literal still present in: {hits}"
