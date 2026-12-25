"""The live redis-stopped test stops both redis nodes and accepts no 2xx, checked in process (the live test needs the stack).

Parses tests/security/test_live.py without importing it, so no gateway, CA or docker is needed.
"""
import ast
from pathlib import Path

LIVE = Path(__file__).resolve().parent / "test_live.py"


def _function(name: str) -> ast.AsyncFunctionDef:
    tree = ast.parse(LIVE.read_text(encoding="utf-8"))
    found = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
    assert len(found) == 1, name
    return found[0]


def _compose_services(fn, verb: str) -> set[str]:
    services: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "compose" and node.args:
            if isinstance(node.args[0], ast.Constant) and node.args[0].value == verb:
                services |= {a.value for a in node.args[1:] if isinstance(a, ast.Constant)}
    return services


def test_both_redis_nodes_are_stopped_and_restarted():
    fn = _function("test_redis_stopped_refuses_logged_in_traffic")
    assert _compose_services(fn, "stop") == {"redis", "redis_replica"}
    assert _compose_services(fn, "start") == {"redis", "redis_replica"}


def test_outage_answers_exactly_503():
    fn = _function("test_redis_stopped_refuses_logged_in_traffic")
    asserts = [n for n in ast.walk(fn) if isinstance(n, ast.Assert)]
    source = [ast.get_source_segment(LIVE.read_text(encoding="utf-8"), a) for a in asserts]
    assert any("status == 503" in s for s in source), source
    assert not any("not 200 <= status < 300" in s for s in source), source
    assert not any("== 200" in s or "in (200" in s for s in source), source
