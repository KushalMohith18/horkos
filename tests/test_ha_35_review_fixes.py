"""PostgreSQL HA review fixes (#35), checked statically. No Docker and no live database."""
import re
import shlex
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PG = ROOT / "deploy" / "postgres"
ROLES = ("horkos_gateway", "horkos_record_writer", "horkos_admin")


def healthcheck_test() -> str:
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    kind, command = services["postgres"]["healthcheck"]["test"]
    assert kind == "CMD-SHELL"
    return command


def test_healthcheck_survives_shell_splitting_and_runs_the_script():
    command = healthcheck_test()
    # Quotes inside the YAML value were what stripped the role names; the value must not contain any.
    assert "'" not in command
    assert shlex.split(command) == ["su-exec", "postgres", "sh", "/deploy/postgres/healthcheck.sh"]
    # The script is mounted at that path in the postgres service.
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert "./deploy/postgres:/deploy/postgres:ro" in services["postgres"]["volumes"]


def test_healthcheck_script_requires_all_three_service_logins():
    text = (PG / "healthcheck.sh").read_text(encoding="utf-8")
    assert "pg_isready" in text
    assert "rolname IN ('horkos_gateway','horkos_record_writer','horkos_admin')" in text
    assert "[ \"$n\" = 3 ]" in text
    # The SQL argument must reach psql as one token with the role names quoted for SQL.
    sql_line = next(line for line in text.splitlines() if "pg_roles" in line)
    sql = re.search(r'-c "(.*)"\)$', sql_line).group(1)
    assert "IN ('horkos_gateway','horkos_record_writer','horkos_admin')" in sql


def test_post_bootstrap_commits_locally_before_any_psql():
    lines = (PG / "post_bootstrap.sh").read_text(encoding="utf-8").splitlines()
    export = [i for i, line in enumerate(lines) if line.strip() == "export PGOPTIONS='-c synchronous_commit=local'"]
    first_psql = next(i for i, line in enumerate(lines) if line.startswith("psql "))
    assert export and export[0] < first_psql, "PGOPTIONS must be exported before the first psql call"


def test_readme_dump_uses_postgres_user_not_su_exec():
    text = (PG / "README.md").read_text(encoding="utf-8")
    step2 = next(line for line in text.splitlines() if line.startswith("   `docker compose exec -T postgres") and "pg_dump" in line)
    assert "pg_dump -U postgres -Fc -d horkos" in step2
    assert "su-exec" not in step2
