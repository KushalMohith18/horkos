"""Edge and load balancer nginx layout (#34), checked statically. No Docker, no nginx binary.

Client address: the edge sends PROXY protocol, the load balancers read it, and only the edge's pinned address may set it.
Availability: upstream names re-resolve through Docker DNS, so a stopped or recreated load balancer does not stop the edge.
"""
import ipaddress
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
EDGE = (ROOT / "deploy" / "edge" / "nginx.conf").read_text(encoding="utf-8")
LB = (ROOT / "deploy" / "lb" / "nginx.conf").read_text(encoding="utf-8")
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]


def directives(text: str) -> list[str]:
    no_comments = re.sub(r"#[^\n]*", "", text)
    return [" ".join(d.split()) for d in re.split(r"[;{}]", no_comments) if d.strip()]


def edge_ip() -> str:
    return SERVICES["edge"]["networks"]["internal"]["ipv4_address"]


def test_edge_sends_proxy_protocol():
    assert "proxy_protocol on" in directives(EDGE)


def test_lb_accepts_proxy_protocol_and_reads_client_address():
    d = directives(LB)
    assert any(x.startswith("listen 8443 ssl") and "proxy_protocol" in x.split() for x in d)
    assert "real_ip_header proxy_protocol" in d


def test_lb_trusts_only_the_edge_address():
    trusted = [x.split()[1] for x in directives(LB) if x.startswith("set_real_ip_from")]
    assert trusted == [edge_ip()], f"set_real_ip_from must be the edge's pinned address only, found {trusted}"
    assert "/" not in trusted[0], "a subnet would let every container on the internal network set the client address"


def test_edge_address_is_inside_pinned_internal_subnet():
    subnet = COMPOSE["networks"]["internal"]["ipam"]["config"][0]["subnet"]
    assert ipaddress.ip_address(edge_ip()) in ipaddress.ip_network(subnet)


def test_edge_address_is_outside_dynamic_pool():
    # Without ip_range Docker can hand the edge's address to another container first.
    ipam = COMPOSE["networks"]["internal"]["ipam"]["config"][0]
    assert "ip_range" in ipam, "internal network must reserve the edge address with ip_range"
    pool = ipaddress.ip_network(ipam["ip_range"])
    assert pool.subnet_of(ipaddress.ip_network(ipam["subnet"]))
    assert ipaddress.ip_address(edge_ip()) not in pool


def test_hop_count_stays_one():
    env = SERVICES["gateway"]["environment"]
    assert env["HORKOS_TRUSTED_PROXY_HOPS"] == "1"
    assert "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for" in directives(LB)


def test_edge_resolves_load_balancers_at_runtime():
    d = directives(EDGE)
    assert "resolver 127.0.0.11 valid=1s ipv6=off" in d
    assert "zone lbs 64k" in d
    servers = [x for x in d if x.startswith("server lb_")]
    assert len(servers) == 2 and all(x.split()[-1] == "resolve" for x in servers), servers
