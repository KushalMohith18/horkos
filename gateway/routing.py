"""Matches a request to an access-table row. Unknown route returns (None, {})."""
import re

from common.rules import Rule

_PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_-]*)\}")


def _group(name: str) -> str:
    """Python group names are identifiers, so a name with '-' is stored hex-encoded (no two names can collide)."""
    return "p" + name.encode().hex()


def _pattern(template: str) -> re.Pattern:
    """Static text is escaped (a '.' in the spec is a dot); parameters match one safe segment; fullmatch rejects a trailing newline."""
    out, pos = [], 0
    for found in _PARAM.finditer(template):
        out.append(re.escape(template[pos:found.start()]))
        out.append(f"(?P<{_group(found.group(1))}>[A-Za-z0-9_-]{{1,64}})")
        pos = found.end()
    out.append(re.escape(template[pos:]))
    return re.compile("".join(out))


def compile_table(rules: list[Rule]) -> list[tuple[re.Pattern, Rule]]:
    table = []
    for rule in sorted(rules, key=lambda r: len(_PARAM.findall(r.path))):   # static before templated
        table.append((_pattern(rule.path), rule))
    return table


def match(table, method: str, path: str):
    for pattern, rule in table:
        if rule.method == method and (found := pattern.fullmatch(path)):
            return rule, {bytes.fromhex(key[1:]).decode(): value for key, value in found.groupdict().items()}
    return None, {}
