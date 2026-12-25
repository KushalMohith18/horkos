"""Copies new audit_log rows, in id order and once each, to a copy file (one JSON line per row).

The database keeps the chain (admin/audit.py verify); this copy lives outside it, so a removed last row is still visible.
Position is stored after the lines are fsynced: a crash between the two repeats lines, and the line's id shows that.
shortcut: a plain append-only file on a volume, not object-locked storage, upgrade to write-once storage before production.
"""
import asyncio
import json
import logging
import os

from common import config

log = logging.getLogger("writer.audit_copy")
BATCH = 500


def _line(row: dict) -> str:
    row = {**row, "ts": row["ts"].isoformat(), "prev_hash": row["prev_hash"].hex(), "hash": row["hash"].hex()}
    return json.dumps(row, separators=(",", ":"), default=str) + "\n"


async def run(store) -> None:
    path = config.env("HORKOS_AUDIT_COPY", "/data/audit-copy.jsonl")
    while True:
        try:
            if not store.lead():  # standby copy
                await asyncio.sleep(1)
                continue
            rows = store.audit_copy_read(store.audit_copy_position(), BATCH)
            if not rows:
                await asyncio.sleep(1)
                continue
            with open(path, "a", encoding="utf-8") as f:
                f.write("".join(_line(r) for r in rows))
                f.flush()
                os.fsync(f.fileno())
            store.audit_copy_mark(rows[-1]["id"])
        except asyncio.CancelledError:
            raise
        except Exception:
            log.warning("audit copy error; retrying")  # no row content in the log
            await asyncio.sleep(1)
