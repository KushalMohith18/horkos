"""#189 a fresh clone starts: load balancers never bind-mount a file that init has not written yet.

Checked in process against docker-compose.yml and common/init_secrets.py. No Docker, no compose ports.
Bug: lb_a and lb_b mounted single files from ./secrets/gateway, so Docker created directories at those
paths before init wrote the files, and init failed with IsADirectoryError.
"""
from pathlib import Path

import yaml

from common import init_secrets

ROOT = Path(__file__).resolve().parents[1]
LB_SERVICES = ("lb_a", "lb_b")
TLS_FILES = {"tls_cert.pem", "tls_key.pem", "ca_cert.pem"}  # the names deploy/lb/nginx.conf reads from /run/horkos


def _services():
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]


def _secret_mounts(service: dict) -> list[str]:
    """Host sources of the service's volumes that live under ./secrets."""
    sources = []
    for volume in service.get("volumes", []):
        if isinstance(volume, str) and volume.startswith("./secrets"):
            sources.append(volume.split(":", 1)[0])
        elif isinstance(volume, dict) and str(volume.get("source", "")).startswith("./secrets"):
            sources.append(volume["source"])
    return sources


def _reaches_init_completed(services: dict, name: str, seen=None) -> bool:
    """True when the service waits for init to complete, directly or through its dependencies."""
    seen = seen or set()
    if name in seen:
        return False
    seen.add(name)
    depends = services.get(name, {}).get("depends_on", {})
    deps = depends.items() if isinstance(depends, dict) else ((d, {}) for d in depends)
    for dep, opts in deps:
        if dep == "init" and opts.get("condition") == "service_completed_successfully":
            return True
        if _reaches_init_completed(services, dep, seen):
            return True
    return False


def test_no_service_bind_mounts_a_single_secret_file():
    # Docker creates a directory for a missing file source, so a file mount breaks a fresh first start
    for name, service in _services().items():
        for source in _secret_mounts(service):
            assert not Path(source).suffix, f"{name} mounts single file {source}"


def test_every_service_with_secrets_waits_for_init_to_complete():
    services = _services()
    for name, service in services.items():
        if name != "init" and _secret_mounts(service):
            assert _reaches_init_completed(services, name), f"{name} can start before init wrote its secrets"


def test_load_balancers_mount_only_their_own_tls_directory(tmp_path):
    init_secrets.main(tmp_path)  # a fresh clone: no secrets directory yet
    services = _services()
    for lb in LB_SERVICES:
        mounts = _secret_mounts(services[lb])
        assert mounts, f"{lb} has no secrets mount"
        for source in mounts:
            directory = tmp_path / Path(source).relative_to("./secrets")
            assert directory.is_dir(), f"{lb} mount {source} is not a directory init writes"
            # Only the TLS files: the load balancer must not hold the HMAC, Redis, PostgreSQL or client keys
            assert {p.name for p in directory.iterdir()} == TLS_FILES, f"{lb} directory {source} holds extra secrets"


def test_load_balancer_mounts_give_nginx_all_its_tls_files(tmp_path):
    init_secrets.main(tmp_path)
    services = _services()
    for lb in LB_SERVICES:
        mounts = [(v.split(":")[0], v.split(":")[1]) for v in services[lb]["volumes"]
                  if isinstance(v, str) and v.startswith("./secrets")]
        for name in TLS_FILES:
            target = f"/run/horkos/{name}"
            provided = False
            for source, dst in mounts:
                host = tmp_path / Path(source).relative_to("./secrets")
                if dst == "/run/horkos" and (host / name).is_file():
                    provided = True  # directory mount holding the file
                if dst == target and host.is_file():
                    provided = True  # single-file mount of a file init wrote
            assert provided, f"{lb} does not get {target} after init"
