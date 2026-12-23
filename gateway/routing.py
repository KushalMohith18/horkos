"""Matches a request to an access-table row. Unknown route returns (None, {})."""
import re

from common.rules import Rule

_PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def compile_table(rules: list[Rule]) -> list[tuple[re.Pattern, Rule]]:
    table = []
    for rule in sorted(rules, key=lambda r: len(_PARAM.findall(r.path))):   # static before templated
        pattern = _PARAM.sub(r"(?P<\1>[A-Za-z0-9_-]{1,64})", rule.path)
        table.append((re.compile(f"^{pattern}$"), rule))
    return table


def match(table, method: str, path: str):
    for pattern, rule in table:
        if rule.method == method and (found := pattern.match(path)):
            return rule, found.groupdict()
    return None, {}
