"""High availability layout (#34), checked statically: compose topology, Sentinel config, README limits. No Docker.

Live failover is tested by QA; these tests only prove the layout the ticket asks for.
"""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
LB_WORDS = ("haproxy", "nginx", "envoy", "traefik")


def blob(name: str) -> str:
    return yaml.safe_dump(SERVICES[name]).lower()


def instances(name: str) -> int:
    return int(SERVICES[name].get("deploy", {}).get("replicas", 1))


def matching(*words: str) -> list[str]:
    return [n for n in SERVICES if any(w in n.lower() or w in blob(n) for w in words)]


def test_two_load_balancer_instances():
    lbs = [n for n in SERVICES if any(w in blob(n) for w in LB_WORDS)]
    assert sum(instances(n) for n in lbs) >= 2, f"need two load balancer instances, found {lbs}"


def test_two_gateway_copies():
    gateways = [n for n in SERVICES if n.startswith("gateway") or
                SERVICES[n].get("build", {}).get("dockerfile") == "gateway/Dockerfile"]
    assert sum(instances(n) for n in gateways) >= 2, f"need two gateway copies, found {gateways}"


def test_redis_replica_follows_primary():
    replicas = [n for n in SERVICES if "replicaof" in blob(n) or "replica" in n.lower()]
    assert replicas, "no Redis replica service"
    assert all("redis" in blob(n) for n in replicas)


def test_at_least_three_sentinels():
    sentinels = [n for n in SERVICES if "sentinel" in blob(n)]
    assert sum(instances(n) for n in sentinels) >= 3, f"need three or more Sentinel members, found {sentinels}"


@pytest.mark.parametrize("name", ["gateway", "admin"])
def test_gateway_and_admin_find_primary_through_sentinel(name):
    assert "sentinel" in blob(name), f"{name} must find the Redis primary through Sentinel"


@pytest.mark.parametrize("name", ["gateway", "admin"])
def test_no_fixed_redis_primary_address(name):
    env = SERVICES[name].get("environment") or {}
    if isinstance(env, list):
        env = dict(item.split("=", 1) for item in env)
    assert env.get("REDIS_HOST") != "redis", f"{name} must not hard-code the Redis primary host"


def test_ha_infrastructure_not_published_to_host():
    # Load balancers publish the client entry ports by design; data-plane services must not.
    infra = [n for n in SERVICES if n.startswith(("redis", "sentinel", "postgres"))]
    exposed = [n for n in infra if "ports" in SERVICES[n]]
    assert infra, "no Redis or Sentinel services found"
    assert not exposed, f"infrastructure services must not publish ports: {exposed}"


def test_ha_infrastructure_on_internal_network_only():
    infra = [n for n in SERVICES if n.startswith(("redis", "sentinel"))]
    for name in infra:
        assert SERVICES[name].get("networks") == ["internal"], f"{name} must stay on the internal network"


def test_sentinel_config_quorum():
    confs = list((ROOT / "deploy" / "redis").rglob("*"))
    monitor = [line for p in confs if p.is_file() for line in p.read_text(encoding="utf-8").splitlines()
               if re.match(r"\s*sentinel\s+monitor\s", line)]
    assert monitor, "deploy/redis has no 'sentinel monitor' line"
    quorum = int(monitor[0].split()[-1])
    sentinels = sum(instances(n) for n in SERVICES if "sentinel" in blob(n))
    assert 2 <= quorum <= sentinels, f"quorum {quorum} must be at least 2 and at most {sentinels} Sentinels"


def test_load_balancer_config_present():
    files = [p for p in (ROOT / "deploy" / "lb").rglob("*") if p.is_file()]
    assert files, "deploy/lb has no configuration"


def test_readme_states_single_host_limits():
    text = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    assert "single point of failure" in text
    assert "single host" in text or "one machine" in text


@pytest.fixture
def secrets_dir(tmp_path, monkeypatch):
    (tmp_path / "redis_password").write_text("test-only-password")
    (tmp_path / "ca_cert.pem").write_text("unused")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    return tmp_path


def test_redis_client_uses_sentinel_when_configured(secrets_dir, monkeypatch):
    from redis.asyncio.sentinel import SentinelConnectionPool

    from common import config

    monkeypatch.setenv("REDIS_SENTINELS", "sentinel1:26379,sentinel2:26379,sentinel3:26379")
    client = config.redis_client(decode_responses=True)
    assert isinstance(client.connection_pool, SentinelConnectionPool)
    assert client.connection_pool.connection_kwargs["ssl_cert_reqs"] == "required"


def test_redis_client_fixed_host_without_sentinels(secrets_dir, monkeypatch):
    from common import config

    monkeypatch.delenv("REDIS_SENTINELS", raising=False)
    monkeypatch.setenv("REDIS_HOST", "redis")
    client = config.redis_client(decode_responses=True)
    assert client.connection_pool.connection_kwargs["host"] == "redis"
    assert client.connection_pool.connection_kwargs["ssl_cert_reqs"] == "required"


def _redis_hostnames() -> set[str]:
    # Every name a client dials for Redis or Sentinel: the services that mount the redis secrets, plus the Sentinel list
    names = {n for n, s in SERVICES.items() if any(str(v).startswith("./secrets/redis:") for v in s.get("volumes", []))}
    env = SERVICES["gateway"].get("environment") or {}
    names |= {item.rsplit(":", 1)[0] for item in env["REDIS_SENTINELS"].split(",")}
    return names


def test_redis_certificate_covers_dialled_hostnames(tmp_path):
    from cryptography import x509

    from common.init_secrets import _tls

    _tls(tmp_path)
    cert = x509.load_pem_x509_certificate((tmp_path / "redis" / "tls_cert.pem").read_bytes())
    sans = set(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
    assert {"redis", "redis_replica", "sentinel1", "sentinel2", "sentinel3"} <= _redis_hostnames()
    assert _redis_hostnames() <= sans, f"redis certificate lacks {_redis_hostnames() - sans}"


def test_sentinel_announces_host_names():
    assert "sentinel announce-hostnames yes" in (ROOT / "deploy" / "redis" / "sentinel.conf").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["redis", "redis_replica"])
def test_replica_announces_its_own_host_name(name):
    assert f"--replica-announce-ip {name} " in " ".join(SERVICES[name]["command"]) + " "


@pytest.mark.parametrize("name", ["lb_a", "lb_b"])
def test_load_balancer_mounts_only_tls_files(name):
    secret_mounts = [v for v in SERVICES[name]["volumes"] if "secrets" in v]
    assert secret_mounts, f"{name} must mount its TLS files"
    allowed = {"tls_cert.pem", "tls_key.pem", "ca_cert.pem"}
    for mount in secret_mounts:
        source = mount.split(":")[0]
        assert source.startswith("./secrets/gateway/") and source.rsplit("/", 1)[1] in allowed, \
            f"{name} must not mount {source}"
    assert not any(v.split(":")[0] == "./secrets/gateway" for v in SERVICES[name]["volumes"])


def test_single_client_entry_point():
    # Backend Lead (#34): clients must have one entry address. Two published load balancer ports do not meet that.
    published = [p for n in SERVICES if any(w in blob(n) for w in LB_WORDS) for p in SERVICES[n].get("ports", [])]
    assert len(published) == 1, f"clients need one entry point, load balancers publish {published}"
