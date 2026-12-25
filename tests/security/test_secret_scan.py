"""tools/secret_scan.py: planted secrets are caught, the output never shows the value, the repository is clean."""
import hashlib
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
    plant_secret(repo)
    assert scan(repo, "--logs", stdin="gateway ok\n").returncode == 0


@pytest.mark.parametrize("line", ['otp=493817', 'verification_code: "208841"', "totp_secret=JBSWY3DPEHPK3PXP",
                                  'password="hunter2-long"'])
def test_labelled_otp_and_password_in_logs_fail(repo, line):
    bad = scan(repo, "--logs", stdin=f"gateway ok\n{line}\n")
    assert bad.returncode == 1 and "<stdin>:2: labelled-" in bad.stdout
    assert "493817" not in bad.stdout and "hunter2" not in bad.stdout


@pytest.mark.parametrize("line,rule,secret", [
    ("Authorization: Bearer " + "Qz7" * 12, "bearer-token", "Qz7Qz7"),
    ("cookie: __Host-horkos_session=" + "Vk4" * 12, "session-cookie", "Vk4Vk4"),
    ("set-cookie: __Host-horkos_pending=" + "Vk4" * 12 + "; Secure", "session-cookie", "Vk4Vk4"),
    ('{"recovery_codes": ["0a1b2-c3d4e"]}', "recovery-code", "0a1b2"),
])
def test_opaque_tokens_and_recovery_codes_in_logs_fail(repo, line, rule, secret):
    bad = scan(repo, "--logs", stdin=f"gateway ok\n{line}\n")
    assert bad.returncode == 1 and f"<stdin>:2: {rule}" in bad.stdout
    assert secret not in bad.stdout + bad.stderr


@pytest.mark.parametrize("line,rule", [
    ("login user c1@acme.test ok", "email-address"),
    ("opaque " + "Ab3" * 11 + " logged", "opaque-token"),
    ("code 0a1b2-c3d4e in output", "recovery-code-shape"),
])
def test_unlabelled_personal_data_and_tokens_in_logs_fail(repo, line, rule):
    bad = scan(repo, "--logs", stdin=f"gateway ok\n{line}\n")
    assert bad.returncode == 1 and f"<stdin>:2: {rule}" in bad.stdout
    assert "c1@acme.test" not in bad.stdout and "Ab3Ab3" not in bad.stdout


def test_ordinary_log_lines_are_not_flagged(repo):
    plain = "GET /orders/ord-1001 200 3ms trace req-0123456789-abcdef-logged uuid-like"
    plant_secret(repo)  # --logs exits 2 without known values, so the clean case needs them
    assert scan(repo, "--logs", stdin=f"gateway ok\n{plain}\nid abcdefghijklmnopqrstuvwxyzabcdef\n").returncode == 0


def test_labelled_patterns_stay_out_of_source_files(repo):
    track(repo, "src/app.py", 'password = os.environ["DB_PASSWORD"]\notp = 123456\n')
    assert scan(repo).returncode == 0


def plant_secret(repo: Path) -> None:
    (repo / "secrets" / "client").mkdir(parents=True, exist_ok=True)
    (repo / "secrets" / "client" / "test_key").write_text(SECRET_VALUE, encoding="utf-8")


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-32"])
def test_wide_encoded_file_is_scanned(repo, encoding):
    path = repo / "dump.txt"
    path.write_bytes(f"token {GITHUB_TOKEN}\n".encode(encoding))
    subprocess.run(["git", "-C", str(repo), "add", "dump.txt"], check=True)
    result = scan(repo)
    assert result.returncode == 1 and "dump.txt:1: github-token" in result.stdout


def test_missing_secrets_is_reported_and_logs_do_not_pass(repo):
    track(repo, "src/app.py", "print('hello')\n")
    tracked = scan(repo)
    assert tracked.returncode == 0 and "known-value check skipped" in tracked.stderr
    logs = scan(repo, "--logs", stdin="gateway ok\n")
    assert logs.returncode == 2 and "known-value check skipped" in logs.stderr


def test_checksum_manifest_passes_only_for_the_real_digest(repo):
    track(repo, "set/run.py", "print(1)\n")
    digest = hashlib.sha256((repo / "set" / "run.py").read_bytes()).hexdigest()
    track(repo, "set/SHA256", f"{digest} *run.py\n")
    assert scan(repo).returncode == 0
    track(repo, "set/SHA256", f"{digest} *run.py\n{'ab' * 32} *run.py\n")
    result = scan(repo)
    assert result.returncode == 1
    assert "set/SHA256:2: long-hex" in result.stdout and "SHA256:1:" not in result.stdout
    track(repo, "notes.txt", f"{digest} *run.py\n")
    assert "notes.txt:1: long-hex" in scan(repo).stdout


def test_history_catches_a_secret_removed_in_a_later_commit(repo):
    author = ["-c", "user.name=qa", "-c", "user.email=qa@example.invalid", "-c", "commit.gpgsign=false"]
    track(repo, "config/app.txt", f"token {GITHUB_TOKEN}\n")
    subprocess.run(["git", "-C", str(repo), *author, "commit", "-q", "-m", "add"], check=True)
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "config/app.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), *author, "commit", "-q", "-m", "remove"], check=True)
    assert scan(repo).returncode == 0  # the tree is clean, so the default scan passes
    result = scan(repo, "--history")
    assert result.returncode == 1 and "config/app.txt:1: github-token" in result.stdout
    assert GITHUB_TOKEN not in result.stdout


def test_history_catches_secrets_added_by_a_merge_or_in_utf16(repo):
    git = ["git", "-C", str(repo), "-c", "user.name=qa", "-c", "user.email=qa@example.invalid",
           "-c", "commit.gpgsign=false"]

    def run(*args):
        subprocess.run([*git, *args], check=True, capture_output=True)

    run("commit", "-q", "--allow-empty", "-m", "base")
    run("checkout", "-q", "-b", "side")
    run("commit", "-q", "--allow-empty", "-m", "side")
    run("checkout", "-q", "-")
    run("merge", "-q", "--no-ff", "--no-commit", "side")
    track(repo, "merged.txt", f"token {GITHUB_TOKEN}\n")  # exists only in the merge commit
    run("commit", "-q", "-m", "merge")
    (repo / "wide.txt").write_bytes(f"token {GITHUB_TOKEN}\n".encode("utf-16"))
    run("add", "wide.txt")
    run("commit", "-q", "-m", "wide")
    out = scan(repo, "--history").stdout
    assert "merged.txt:1: github-token" in out and "wide.txt:1: github-token" in out
    assert GITHUB_TOKEN not in out


def test_history_passes_manifest_digests_and_clean_history(repo):
    author = ["-c", "user.name=qa", "-c", "user.email=qa@example.invalid", "-c", "commit.gpgsign=false"]
    track(repo, "set/run.py", "print(1)\n")
    digest = hashlib.sha256((repo / "set" / "run.py").read_bytes()).hexdigest()
    track(repo, "set/SHA256", f"{digest} *run.py\n")
    subprocess.run(["git", "-C", str(repo), *author, "commit", "-q", "-m", "clean"], check=True)
    assert scan(repo, "--history").returncode == 0


def test_not_a_git_repository_exits_two(tmp_path):
    assert scan(tmp_path).returncode == 2


def test_repository_itself_is_clean():
    result = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, result.stdout


# Redis and Sentinel print their node and replication IDs (40 hex) in the stack logs. They are not secrets, but only
# these exact message shapes may pass; any other long hex, and any known secret on the same line, still fails.
REDIS_ID = "9f2c4e7a" + "1b3d5f60718293a4" + "b5c6d7e8f9012345"  # split so this file itself holds no 40-hex run
REPLID = "0a1b2c3d4e5f6071" + "8293a4b5c6d7e8f9" + "01234567"
ID_MESSAGES = [
    f"sentinel1-1  | 1:X 25 Dec 2026 07:30:00.000 * Sentinel ID is {REDIS_ID}",
    f"sentinel1-1  | 1:X 25 Dec 2026 07:30:00.500 * +sentinel sentinel {REDIS_ID} 10.0.0.5 26379 @ mymaster 10.0.0.9 6379",
    f"redis_replica-1  | 1:S 25 Dec 2026 07:30:01.000 * Full resync from master: {REPLID}:1024",
    f"redis_replica-1  | 1:S 25 Dec 2026 07:30:01.500 * Trying a partial resynchronization (request {REPLID}:1024).",
]
MISMATCH = ("redis-1  | 1:M 25 Dec 2026 07:30:02.000 # Partial resynchronization not accepted: Replication ID mismatch "
            f"(Replica asked for '{REDIS_ID}', my replication IDs are '{REPLID}' and '{'0' * 40}')")


def test_redis_and_sentinel_id_messages_pass_logs(repo):
    plant_secret(repo)  # --logs exits 2 without known values
    result = scan(repo, "--logs", stdin="gateway ok\n" + "\n".join(ID_MESSAGES) + "\n")
    assert result.returncode == 0, result.stdout


def test_replication_id_mismatch_message_passes_logs(repo):
    # Real Redis text carries three 40-hex IDs on one line (the asked-for ID and both of the master's IDs).
    plant_secret(repo)
    result = scan(repo, "--logs", stdin=f"gateway ok\n{MISMATCH}\n")
    assert result.returncode == 0, result.stdout


def test_other_long_hex_in_logs_still_fails(repo):
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=f"redis-1  | id {REDIS_ID}\nsentinel1-1  | Sentinel ID is {REDIS_ID}a\n")
    assert bad.returncode == 1
    assert "<stdin>:1: long-hex" in bad.stdout and "<stdin>:2: long-hex" in bad.stdout


def test_known_secret_on_an_id_message_line_still_fails(repo):
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=f"sentinel1-1  | Sentinel ID is {REDIS_ID} {SECRET_VALUE}\n")
    assert bad.returncode == 1 and "<stdin>:1: known-secret-value" in bad.stdout
    assert SECRET_VALUE not in bad.stdout + bad.stderr


# Sentinel leader votes and config updates, and the replica's secondary-ID change, carry 40-hex IDs in the same way.
# Each of these exact shapes must pass --logs, and nothing else on those lines may.
FAILOVER_MESSAGES = [
    f"sentinel2-1  | 1:X 25 Dec 2026 07:31:00.000 # +vote-for-leader {REDIS_ID} 7",
    f"sentinel2-1  | 1:X 25 Dec 2026 07:31:00.100 # {REDIS_ID} voted for {REPLID} 7",
    f"sentinel2-1  | 1:X 25 Dec 2026 07:31:00.200 # +config-update-from sentinel {REDIS_ID} 10.0.0.6 26379 "
    f"@ horkos-primary 10.0.0.9 6379",
    f"redis_replica-1  | 1:S 25 Dec 2026 07:31:01.000 * Setting secondary replication ID to {REPLID}, "
    f"valid up to offset: 2048. New replication ID is {REDIS_ID}",
]


def test_failover_id_messages_pass_logs(repo):
    plant_secret(repo)
    result = scan(repo, "--logs", stdin="gateway ok\n" + "\n".join(FAILOVER_MESSAGES) + "\n")
    assert result.returncode == 0, result.stdout


@pytest.mark.parametrize("index", range(len(FAILOVER_MESSAGES)))
def test_failover_id_message_with_extra_hex_still_fails(repo, index):
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=FAILOVER_MESSAGES[index] + " " + "ab" * 20 + "\n")
    assert bad.returncode == 1 and "<stdin>:1: long-hex" in bad.stdout


def test_known_secret_on_failover_id_line_still_fails(repo):
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=FAILOVER_MESSAGES[0] + f" {SECRET_VALUE}\n")
    assert bad.returncode == 1 and "<stdin>:1: known-secret-value" in bad.stdout
    assert SECRET_VALUE not in bad.stdout + bad.stderr


# A replica that starts a fresh backlog logs its two new replication IDs. Only this exact shape may pass --logs.
BACKLOG_MESSAGE = (f"redis_replica-1  | 1:S 25 Dec 2026 07:32:00.000 * Replication backlog created, "
                   f"my new replication IDs are '{REPLID}' and '{REDIS_ID}'")


def test_replication_backlog_message_passes_logs(repo):
    plant_secret(repo)
    result = scan(repo, "--logs", stdin=f"gateway ok\n{BACKLOG_MESSAGE}\n")
    assert result.returncode == 0, result.stdout


def test_replication_backlog_message_with_extra_hex_still_fails(repo):
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=BACKLOG_MESSAGE + " " + "ab" * 20 + "\n")
    assert bad.returncode == 1 and "<stdin>:1: long-hex" in bad.stdout


def test_known_secret_on_replication_backlog_line_still_fails(repo):
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=BACKLOG_MESSAGE + f" {SECRET_VALUE}\n")
    assert bad.returncode == 1 and "<stdin>:1: known-secret-value" in bad.stdout
    assert SECRET_VALUE not in bad.stdout + bad.stderr


# PostgreSQL logs its mock authentication nonce (64 hex) once at each start of an existing data volume, for the
# primary and the standby. The nonce is not a credential, but only this exact message may pass --logs.
NONCE = "3c9e1a7b5d2f4086" + "a1b2c3d4e5f60718" + "293a4b5c6d7e8f90" + "1a2b3c4d5e6f7081"
NONCE_MESSAGES = [
    f"postgres-1  | 2026-12-25 09:30:00.000 UTC [1] LOG:  Mock authentication nonce: {NONCE}",
    f"postgres_standby-1  | 2026-12-25 09:30:00.500 UTC [1] LOG:  Mock authentication nonce: {NONCE}",
]


@pytest.mark.parametrize("message", NONCE_MESSAGES)
def test_postgres_mock_nonce_message_passes_logs(repo, message):
    plant_secret(repo)  # --logs exits 2 without known values
    result = scan(repo, "--logs", stdin=f"gateway ok\n{message}\n")
    assert result.returncode == 0, result.stdout


@pytest.mark.parametrize("message", NONCE_MESSAGES)
def test_postgres_mock_nonce_message_with_extra_hex_still_fails(repo, message):
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=f"{message} {'ab' * 20}\n")
    assert bad.returncode == 1 and "<stdin>:1: long-hex" in bad.stdout


def test_same_nonce_under_another_label_still_fails(repo):
    # No broader rule: only the exact "Mock authentication nonce:" message is exempt.
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=f"postgres-1  | LOG:  session nonce: {NONCE}\n")
    assert bad.returncode == 1 and "<stdin>:1: long-hex" in bad.stdout
    assert NONCE not in bad.stdout


def test_known_secret_on_nonce_line_still_fails(repo):
    plant_secret(repo)
    bad = scan(repo, "--logs", stdin=f"{NONCE_MESSAGES[0]} {SECRET_VALUE}\n")
    assert bad.returncode == 1 and "<stdin>:1: known-secret-value" in bad.stdout
    assert SECRET_VALUE not in bad.stdout + bad.stderr
