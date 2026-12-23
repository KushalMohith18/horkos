"""tools/secret_scan.py: planted secrets are caught, the output never shows the value, the repository is clean."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "tools" / "secret_scan.py"
PRIVATE_KEY_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
GITHUB_TOKEN = "gh" + "p_" + "A" * 36
SECRET_VALUE = "Zq7-planted-value-0123456789"


def scan(root: Path, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), "--root", str(root), *args],
                          input=stdin, capture_output=True, text=True, timeout=120)


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    return tmp_path


def track(repo: Path, name: str, text: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", name], check=True)


def test_planted_private_key_fails_with_file_and_line_only(repo):
    track(repo, "config/app.txt", "first line\n" + PRIVATE_KEY_HEADER + "\n")
    result = scan(repo)
    assert result.returncode == 1
    assert "config/app.txt:2: private-key" in result.stdout
    assert PRIVATE_KEY_HEADER not in result.stdout + result.stderr


def test_planted_token_fails(repo):
    track(repo, "notes.md", f"token {GITHUB_TOKEN}\n")
    result = scan(repo)
    assert result.returncode == 1 and "notes.md:1: github-token" in result.stdout
    assert GITHUB_TOKEN not in result.stdout


def test_value_from_local_secrets_dir_fails_without_printing_it(repo):
    (repo / "secrets" / "client").mkdir(parents=True)
    (repo / "secrets" / "client" / "demo_users.json").write_text(
        json.dumps({"c1@acme.test": SECRET_VALUE}), encoding="utf-8")
    track(repo, "docs/readme.md", f"the password is {SECRET_VALUE}\n")
    result = scan(repo)
    assert result.returncode == 1
    assert "docs/readme.md:1: known-secret-value" in result.stdout
    assert SECRET_VALUE not in result.stdout + result.stderr


def test_clean_repository_exits_zero(repo):
    track(repo, "src/app.py", "print('hello')\n")
    assert scan(repo).returncode == 0


def test_logs_on_stdin_fail_on_a_token_and_pass_when_clean(repo):
    bad = scan(repo, "--logs", stdin=f"gateway ok\nAuthorization leaked {GITHUB_TOKEN}\n")
    assert bad.returncode == 1 and "<stdin>:2: github-token" in bad.stdout
    assert GITHUB_TOKEN not in bad.stdout
    assert scan(repo, "--logs", stdin="gateway ok\n").returncode == 0


def test_not_a_git_repository_exits_two(tmp_path):
    assert scan(tmp_path).returncode == 2


def test_repository_itself_is_clean():
    result = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, result.stdout
