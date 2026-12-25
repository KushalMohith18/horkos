"""#164 success criteria: the latency run over HTTPS with the CA and client certificate.

Checks the wiring only (no stack is started): traffic/latency.py takes --ca-file, --client-cert and --client-key, never
turns certificate verification off, and the latency service in docker-compose.measure.yml uses https URLs and mounts
the CA certificate and the gateway client certificate and key. It never mounts the CA private key.
"""
import json
import ssl
from pathlib import Path

import httpx
import yaml

from common import init_secrets
from traffic import latency

ROOT = Path(__file__).resolve().parents[1]


def _files(tmp_path):
    hmac_file = tmp_path / "gateway_hmac"
    hmac_file.write_bytes(b"gateway-test-secret\n")
    users = tmp_path / "demo_users.json"
    users.write_text(json.dumps({"c1@acme.test": "seeded-password"}))
    test_key = tmp_path / "test_key"
    test_key.write_text("test-key\n")
    init_secrets.main(tmp_path / "secrets")               # real PEM files, the layout the stack uses
    ca = tmp_path / "secrets" / "ca" / "ca_cert.pem"
    cert = tmp_path / "secrets" / "gateway" / "client_cert.pem"
    key = tmp_path / "secrets" / "gateway" / "client_key.pem"
    return ["--url", "https://gateway:8000", "--direct-url", "https://demo_api:8000",
            "--hmac-file", str(hmac_file), "--demo-users-file", str(users), "--test-key-file", str(test_key),
            "--ca-file", str(ca), "--client-cert", str(cert), "--client-key", str(key),
            "--n", "1", "--rate", "1000", "--me-n", "1", "--me-rate", "1"], ca, cert, key


def _capture_clients(monkeypatch):
    """Records the kwargs of every httpx.AsyncClient the script builds, and answers 401 to every request."""
    built = {}
    real = httpx.AsyncClient

    def client(*args, base_url, **kwargs):
        built[base_url] = kwargs
        return real(transport=httpx.MockTransport(lambda request: httpx.Response(401)), base_url=base_url, **kwargs)

    monkeypatch.setattr(latency.httpx, "AsyncClient", client)
    return built


def _verify_is_ca(verify, ca: Path) -> bool:
    """verify is the CA file path, or an SSL context that verifies against that CA."""
    if isinstance(verify, str):
        return Path(verify) == ca
    if isinstance(verify, ssl.SSLContext):
        return verify.verify_mode == ssl.CERT_REQUIRED
    return False


def test_ca_file_verifies_both_gateway_and_direct_clients_and_never_disables_verification(tmp_path, monkeypatch):
    argv, ca, _, _ = _files(tmp_path)
    built = _capture_clients(monkeypatch)
    code = latency.main(argv)
    assert code == 1                                      # sign-in is refused by the mock, so the run stops
    assert set(built) == {"https://gateway:8000", "https://demo_api:8000"}
    for base_url, kwargs in built.items():
        assert kwargs.get("verify") is not False, base_url   # verification is never switched off
        assert _verify_is_ca(kwargs.get("verify"), ca), base_url


def test_direct_demo_api_client_presents_the_gateway_client_certificate(tmp_path, monkeypatch):
    argv, _, cert, key = _files(tmp_path)
    built = _capture_clients(monkeypatch)
    latency.main(argv)
    cert_arg = built["https://demo_api:8000"].get("cert")
    if isinstance(cert_arg, tuple):
        assert (Path(cert_arg[0]), Path(cert_arg[1])) == (cert, key)
    else:
        assert isinstance(cert_arg, ssl.SSLContext)       # a context that loads the chain is also acceptable
        assert cert_arg.verify_mode == ssl.CERT_REQUIRED


def test_latency_source_has_the_new_options_and_no_verification_switch_off():
    source = (ROOT / "traffic" / "latency.py").read_text(encoding="utf-8")
    for option in ("--ca-file", "--client-cert", "--client-key"):
        assert option in source, option
    assert "verify=False" not in source
    assert "CERT_NONE" not in source
    assert "check_hostname = False" not in source


def test_compose_latency_service_uses_https_for_gateway_and_demo_api():
    service = yaml.safe_load((ROOT / "docker-compose.measure.yml").read_text())["services"]["latency"]
    command = " ".join(service["command"])
    assert "https://gateway:8000" in command
    assert "https://demo_api:8000" in command
    assert "http://" not in command


def _mount_target(volumes, source: str) -> str:
    """Container path where the host file `source` is mounted (the mount's target may be any path)."""
    matches = [v.split(":")[1] for v in volumes if v.split(":")[0] == source]
    assert len(matches) == 1, f"expected exactly one mount of {source}, got {matches}"
    return matches[0]


def test_compose_latency_service_mounts_ca_cert_and_gateway_client_pair_and_passes_their_paths():
    service = yaml.safe_load((ROOT / "docker-compose.measure.yml").read_text())["services"]["latency"]
    command, volumes = service["command"], service["volumes"]
    ca_in = _mount_target(volumes, "./secrets/ca/ca_cert.pem")
    cert_in = _mount_target(volumes, "./secrets/gateway/client_cert.pem")
    key_in = _mount_target(volumes, "./secrets/gateway/client_key.pem")
    assert command[command.index("--ca-file") + 1] == ca_in
    assert command[command.index("--client-cert") + 1] == cert_in
    assert command[command.index("--client-key") + 1] == key_in


def test_compose_latency_service_never_mounts_the_ca_private_key_or_jwt_key():
    service = yaml.safe_load((ROOT / "docker-compose.measure.yml").read_text())["services"]["latency"]
    joined = " ".join(service["volumes"]).lower()
    assert "ca_key" not in joined                          # the CA private key never reaches the latency container
    assert "jwt" not in joined and "private" not in joined
