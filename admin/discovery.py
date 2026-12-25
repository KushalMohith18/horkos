"""Suggested rules with their evidence, and the company's relationship graph (BRD FR-03, priorities: Review).

Pure functions: nothing here writes a rule. Suggestions come from the company's drafted rules (path parameter, body
field, query, response) and from foreign keys in an uploaded scan file (structure only, no row data). Every
suggestion carries its evidence. The graph holds only the session company's users and records.
"""
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from common import seed
from common.rules import Rule

MAX_BYTES = 1024 * 1024  # same limit as a specification upload
MAX_NAME = 128
SOURCE = {"path": "path parameter", "body": "body field", "query": "query parameter", "response": "response field"}


class ScanError(ValueError):
    pass


class _FK(BaseModel):
    model_config = ConfigDict(extra="ignore")
    column: str = Field(max_length=MAX_NAME)
    references_table: str = Field(max_length=MAX_NAME)


class _Table(BaseModel):
    model_config = ConfigDict(extra="ignore")
    foreign_keys: list[_FK] = Field(default_factory=list, max_length=200)


class _Scan(BaseModel):
    model_config = ConfigDict(extra="ignore")
    tables: dict[str, _Table] = Field(max_length=500)


def record_type(table: str) -> str:
    return table[:-1] if table.endswith("s") else table  # same rule as tools/owner_export.py


def load_scan(data: bytes) -> dict:
    """Validates an uploaded scan (tools/db_scan.py output). Refuses anything over the limit or malformed."""
    if len(data) > MAX_BYTES:
        raise ScanError("scan is over 1 MB")
    try:
        scan = _Scan.model_validate_json(data)
    except ValidationError:
        raise ScanError("scan is not a valid database structure file")  # no field values echoed
    if any(len(name) > MAX_NAME for name in scan.tables):
        raise ScanError("scan is not a valid database structure file")
    return scan.model_dump()


def _drafted(rows: list) -> list[dict]:
    out = []
    for _, operation, draft in rows:
        for ref in Rule.model_validate_json(draft).object_refs:
            out.append({"operation": operation, "type": ref.type, "ref": ref.name,
                        "evidence": [{"source": SOURCE.get(ref.location, ref.location), "operation": operation,
                                      "name": ref.name}]})
    return out


def _scan_fks(scan: dict) -> list[dict]:
    out = []
    for table, meta in scan["tables"].items():
        for fk in meta["foreign_keys"]:
            out.append({"type": record_type(table), "ref": fk["column"], "type_referenced": record_type(fk["references_table"]),
                        "evidence": [{"source": "scan foreign key", "table": table, "column": fk["column"],
                                      "references": fk["references_table"]}]})
    return out


def build(company: str, rows: list, scan: Optional[dict]) -> dict:
    """rows: (id, operation, draft) of the company's access rows. Returns suggestions and the company's graph."""
    suggestions = _drafted(rows) + (_scan_fks(scan) if scan else [])
    # shortcut: owners come from the demo seed for this company; read the company's owner keys once the import is the only source
    seeded = seed.ownership_import(company)
    users = sorted({o["id"] for o in seeded["objects"] if o["type"] == "user"})
    records = [{"type": o["type"], "id": o["id"], "owner": o["owner"]} for o in seeded["objects"] if o["type"] != "user"]
    reference_edges = [{"from": s["type"], "to": s["type_referenced"], "column": s["ref"]}
                       for s in suggestions if "type_referenced" in s]
    types = sorted({s["type"] for s in suggestions} | {r["type"] for r in records})
    graph = {"company": company, "users": users, "record_types": types, "records": records,
             "reference_edges": reference_edges}
    return {"suggestions": [{k: v for k, v in s.items() if k != "type_referenced"} for s in suggestions], "graph": graph}
