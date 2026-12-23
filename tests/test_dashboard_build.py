from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_admin_image_installs_from_the_lock_file():
    dockerfile = (ROOT / "admin" / "Dockerfile").read_text()
    assert "npm ci" in dockerfile
    assert "npm install" not in dockerfile
    assert (ROOT / "dashboard" / "package-lock.json").is_file()


def test_dashboard_ships_the_icon_it_declares():
    # without one the browser requests /favicon.ico and logs a 404
    assert 'href="/favicon.svg"' in (ROOT / "dashboard" / "index.html").read_text()
    assert (ROOT / "dashboard" / "public" / "favicon.svg").is_file()
