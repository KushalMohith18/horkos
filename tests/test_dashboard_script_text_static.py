"""Issue #11 criterion 3, the part checkable without a browser: event text (which can hold script) is rendered as
text, and the page loads no inline script, so the strict CSP holds. Layout at 1024px, keyboard use and console
errors need the live browser run and stay with QA."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "dashboard" / "src"
RAW_HTML_SINK = re.compile(
    r"dangerouslySetInnerHTML|\.innerHTML\b|insertAdjacentHTML|document\.write|\beval\(|new Function\("
)


def _app_source_files():
    return [p for p in SRC.rglob("*.ts*") if ".test." not in p.name]


def test_dashboard_source_has_no_raw_html_sink():
    hits = [
        f"{p.relative_to(ROOT).as_posix()}:{n}"
        for p in _app_source_files()
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
        if RAW_HTML_SINK.search(line)
    ]
    assert hits == [], f"raw HTML sink found, event text must render as text: {hits}"


def test_index_page_has_no_inline_script_or_handler():
    html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert "<script" not in html.replace('<script type="module" src="/src/main.tsx"></script>', "")
    assert not re.search(r"\son[a-z]+\s*=", html), "inline event handler attribute breaks the CSP"
