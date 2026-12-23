"""Rejects ambiguous requests before anything else looks at them."""
import json
import re
from urllib.parse import parse_qsl

MAX_BODY = 64 * 1024
# No "%" at all: no route or ID needs it, and the backend decodes it, so "p%61y" would dodge the route table.
_BAD_PATH = re.compile(r"%|\\|//|/\.\.?(/|$)")


class Malformed(Exception):
    pass


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Malformed("duplicate JSON key")
    return dict(pairs)


def parse(raw_path: str, raw_query: str, content_type: str, body: bytes):
    """Returns (query dict, parsed JSON or None). Only JSON bodies are accepted."""
    if _BAD_PATH.search(raw_path):
        raise Malformed("path")
    pairs = parse_qsl(raw_query, keep_blank_values=True)
    if len(pairs) != len({k for k, _ in pairs}):
        raise Malformed("duplicate parameter")
    if len(body) > MAX_BODY:
        raise Malformed("body too large")
    data = None
    if body:
        if content_type.split(";")[0].strip().lower() != "application/json":
            raise Malformed("content type")
        try:
            data = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates)
        except (ValueError, RecursionError) as exc:
            raise Malformed("json") from exc
    return dict(pairs), data
