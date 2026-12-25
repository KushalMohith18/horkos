"""Sealed set (#10 part 2): the frozen files match traffic/holdout/SHA256, the case counts match the spec,
and the generator does not import the product or the attack suite (independence rule)."""
import ast
import hashlib
from pathlib import Path

from traffic.holdout import generate

HOLDOUT = Path(__file__).resolve().parents[2] / "traffic" / "holdout"


def manifest():
    rows = [line.split(" *", 1) for line in (HOLDOUT / "SHA256").read_text().splitlines() if line.strip()]
    return {name: digest for digest, name in rows}


def test_every_frozen_file_matches_its_sha256():
    listed = manifest()
    on_disk = {p.name for p in HOLDOUT.iterdir() if p.is_file() and p.name not in ("SHA256", "RESULT.txt", "RESULT-2.txt")}  # run outputs (#10, #236), not part of the set
    assert set(listed) == on_disk, "files added or removed since the set was frozen"
    for name, digest in listed.items():
        assert hashlib.sha256((HOLDOUT / name).read_bytes()).hexdigest() == digest, name


def test_case_counts_match_the_spec():
    normal, attacks = generate.build()
    assert len(normal) == 500
    assert len(attacks) == 50 * len(generate.ATTACK_TYPES) == 350
    for kind in generate.ATTACK_TYPES:
        assert sum(1 for a in attacks if a["kind"] == kind) == 50, kind


def test_generation_is_deterministic():
    assert generate.build() == generate.build()


def test_generator_imports_nothing_from_the_product_or_attack_suite():
    tree = ast.parse((HOLDOUT / "generate.py").read_text())
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(node.module or "")
    forbidden = ("gateway", "admin", "traffic.attacks", "common")
    assert not [m for m in modules if m.split(".")[0] in forbidden or m.startswith(forbidden)], modules
