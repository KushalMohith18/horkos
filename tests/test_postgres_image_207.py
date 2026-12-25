"""PostgreSQL image install (#207), checked without Docker.

The psycopg2 install in deploy/postgres/Dockerfile must never fall back to a source build (which needs cc).
Either pip takes a prebuilt wheel only, or psycopg2 comes from the Alpine package. Real image builds are QA's job.
"""
import re
import shlex
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "deploy/postgres/Dockerfile").read_text(encoding="utf-8")
RUN_TEXT = re.sub(r"\\\r?\n", " ", DOCKERFILE)
PIP_SEGMENT = re.search(r"pip install([^&\n]*)", RUN_TEXT).group(1)
APK_SEGMENT = re.search(r"apk add([^&\n]*)", RUN_TEXT).group(1)
PIP_TOKENS = shlex.split(PIP_SEGMENT)
REQUIREMENTS = [t for t in PIP_TOKENS if not t.startswith("-")]
PSYCOPG_PINS = [r for r in REQUIREMENTS if r.lower().startswith("psycopg2-binary")]
ALPINE_PLATFORMS = ["musllinux_1_2_x86_64", "musllinux_1_2_aarch64"]


def pypi_reachable() -> bool:
    try:
        socket.create_connection(("pypi.org", 443), timeout=5).close()
        return True
    except OSError:
        return False


def test_patroni_pin_unchanged():
    assert "patroni[etcd3]==4.0.4" in REQUIREMENTS


def test_psycopg2_from_apk_when_not_pinned_for_pip():
    if PSYCOPG_PINS:
        pytest.skip("psycopg2 is pinned for pip, wheel resolution is checked below")
    assert "py3-psycopg2" in APK_SEGMENT, "psycopg2 is neither pinned for pip nor provided by apk"
    assert "--system-site-packages" in RUN_TEXT, "the Patroni venv cannot see the apk psycopg2 without --system-site-packages"


@pytest.mark.parametrize("python_version", ["3.12", "3.13", "3.14"])
@pytest.mark.parametrize("platform", ALPINE_PLATFORMS)
def test_psycopg2_pin_resolves_to_alpine_wheel(platform, python_version, tmp_path):
    if not PSYCOPG_PINS:
        pytest.skip("psycopg2 is provided by apk, no pip wheel to resolve")
    if not pypi_reachable():
        pytest.skip("PyPI unreachable, wheel resolution not checked")
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--target", str(tmp_path / "t"),
         "--platform", platform, "--python-version", python_version, "--implementation", "cp", "--only-binary=:all:", *PSYCOPG_PINS],
        capture_output=True, text=True, timeout=300,
    )
    assert result.returncode == 0, result.stderr[-800:]
    assert "Would install psycopg2-binary" in result.stdout
