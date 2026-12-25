"""Database passwords reach only their consumers, survive a re-run, and postgres publishes no port."""
import os
from pathlib import Path

from common import init_secrets

ROOT = Path(__file__).resolve().parents[1]


def test_db_passwords_go_only_to_their_consumers(tmp_path):
    init_secrets.main(tmp_path)
    assert (tmp_path / "gateway" / "pg_gateway_password").exists()
    assert not (tmp_path / "gateway" / "pg_admin_password").exists()
    assert (tmp_path / "admin" / "pg_admin_password").exists()
    assert not (tmp_path / "admin" / "pg_gateway_password").exists()
    assert (tmp_path / "postgres" / "postgres_password").exists()


def test_rerun_keeps_existing_db_passwords(tmp_path):
    init_secrets.main(tmp_path)
    before = (tmp_path / "postgres" / "pg_gateway_password").read_bytes()
    init_secrets.main(tmp_path)
    assert (tmp_path / "postgres" / "pg_gateway_password").read_bytes() == before


def test_postgres_service_is_internal_and_reads_password_from_file():
    text = (ROOT / "docker-compose.yml").read_text()
    pg = text.split("  postgres:", 1)[1].split("\n  redis:", 1)[0]
    assert "ports:" not in pg
    assert "networks: [internal]" in pg
    assert "POSTGRES_PASSWORD_FILE: /run/horkos/postgres_password" in pg
    assert "POSTGRES_PASSWORD:" not in pg
    assert "./common/schema.sql:/docker-entrypoint-initdb.d/10-schema.sql:ro" in pg
    assert "./common/pg_init.sh:/docker-entrypoint-initdb.d/20-logins.sh:ro" in pg
    assert "postgres_data:/var/lib/postgresql/data" in pg


def test_root_init_hands_each_tls_key_to_service_uid_on_first_run_and_rerun(tmp_path, monkeypatch):
    chowned = []
    monkeypatch.setattr(init_secrets.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(init_secrets.os, "chown", lambda p, uid, gid: chowned.append((Path(p).parent.name, Path(p).name, uid)), raising=False)
    expected = {("gateway", "tls_key.pem", 10001), ("demo_api", "tls_key.pem", 10001),
                ("admin", "tls_key.pem", 10001), ("payment_fake", "tls_key.pem", 10001),
                ("redis", "tls_key.pem", 10001), ("postgres", "tls_key.pem", 70),
                ("gateway", "client_key.pem", 10001), ("lb", "tls_key.pem", 10001)}
    init_secrets.main(tmp_path)
    assert set(chowned) == expected and len(chowned) == 8
    chowned.clear()
    init_secrets.main(tmp_path)  # keys that already exist are handed over too
    assert set(chowned) == expected and len(chowned) == 8
    assert not any(name == "ca_key.pem" for _, name, _ in chowned)


def test_load_balancer_copies_match_gateway_tls_files_and_survive_rerun(tmp_path):
    init_secrets.main(tmp_path)
    for name in ("tls_cert.pem", "tls_key.pem", "ca_cert.pem"):
        assert (tmp_path / "lb" / name).read_bytes() == (tmp_path / "gateway" / name).read_bytes()
    assert not (tmp_path / "lb" / "client_key.pem").exists()  # gateway client key never reaches the load balancers
    first = (tmp_path / "lb" / "tls_cert.pem").read_bytes()
    init_secrets.main(tmp_path)
    assert (tmp_path / "lb" / "tls_cert.pem").read_bytes() == first


def test_existing_secrets_directory_gets_load_balancer_copies_on_rerun(tmp_path):
    init_secrets.main(tmp_path)
    for name in ("tls_cert.pem", "tls_key.pem", "ca_cert.pem"):
        (tmp_path / "lb" / name).unlink()  # a stack that predates the load balancer directory
    init_secrets.main(tmp_path)
    assert (tmp_path / "lb" / "tls_key.pem").read_bytes() == (tmp_path / "gateway" / "tls_key.pem").read_bytes()


def test_reissued_gateway_certificate_refreshes_load_balancer_copies(tmp_path):
    init_secrets.main(tmp_path)
    (tmp_path / "gateway" / "tls_cert.pem").unlink()  # forces a reissue of the gateway leaf
    (tmp_path / "gateway" / "tls_key.pem").unlink()
    init_secrets.main(tmp_path)
    for name in ("tls_cert.pem", "tls_key.pem"):
        assert (tmp_path / "lb" / name).read_bytes() == (tmp_path / "gateway" / name).read_bytes()


def test_load_balancer_key_is_owner_only(tmp_path):
    import stat
    init_secrets.main(tmp_path)
    if os.name == "nt":
        return  # POSIX file modes only
    assert stat.S_IMODE((tmp_path / "lb" / "tls_key.pem").stat().st_mode) & 0o077 == 0


def _owner_files(base: Path):
    import json
    users = json.loads((base / "admin" / "dashboard_users.json").read_text())
    codes = json.loads((base / "admin" / "dashboard_setup_codes.json").read_text())
    return [u for u in users if u["role"] == "api_owner"], codes


def test_first_run_creates_the_api_owner_with_no_company_and_a_setup_code(tmp_path):
    init_secrets.main(tmp_path)
    owners, codes = _owner_files(tmp_path)
    assert len(owners) == 1
    assert owners[0]["username"] == init_secrets.API_OWNER and owners[0]["company"] is None
    assert codes[init_secrets.API_OWNER]


def test_rerun_on_an_existing_stack_adds_the_api_owner_and_keeps_other_accounts(tmp_path):
    import json
    init_secrets.main(tmp_path)
    users_path = tmp_path / "admin" / "dashboard_users.json"
    users = [u for u in json.loads(users_path.read_text()) if u["role"] != "api_owner"]
    users_path.write_text(json.dumps(users))  # a stack that predates the API owner
    before = {u["username"]: u["password"] for u in users}

    init_secrets.main(tmp_path)

    owners, codes = _owner_files(tmp_path)
    assert len(owners) == 1 and codes[init_secrets.API_OWNER]
    after = {u["username"]: u["password"] for u in json.loads(users_path.read_text())}
    assert all(after[name] == pw for name, pw in before.items())


def test_api_owner_added_without_setup_codes_file_gives_company_accounts_codes_too(tmp_path):
    import json
    init_secrets.main(tmp_path)
    users = [u for u in json.loads((tmp_path / "admin" / "dashboard_users.json").read_text()) if u["role"] != "api_owner"]
    (tmp_path / "admin" / "dashboard_users.json").write_text(json.dumps(users))  # predates the API owner
    (tmp_path / "admin" / "dashboard_setup_codes.json").unlink()  # and its codes file is missing in every copy
    (tmp_path / "client" / "dashboard_setup_codes.json").unlink()

    init_secrets.main(tmp_path)

    _, codes = _owner_files(tmp_path)
    company_accounts = [u["username"] for u in users]
    assert all(codes.get(name) for name in company_accounts)
    assert codes[init_secrets.API_OWNER]
