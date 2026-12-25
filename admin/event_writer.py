"""Single consumer of the Redis stream keys.EVENTS into PostgreSQL.

The stream position is stored in the same transaction as the rows, so a restart neither loses nor repeats events.
Stored entries are trimmed from the stream, or the gateway would hit its backlog limit and refuse requests.
Errors are logged without record content and retried.
"""
import asyncio
import logging

from common import keys

log = logging.getLogger("admin.event_writer")


async def run(redis, store) -> None:
    while True:
        try:
            done = store.position()
            if done != "0":  # every pass, so a trim that failed or was cut off by a restart is repeated
                ms, seq = done.split("-")
                await redis.xtrim(keys.EVENTS, minid=f"{ms}-{int(seq) + 1}", approximate=False)
            batches = await redis.xread({keys.EVENTS: done}, count=200, block=1000)
            if not batches:
                continue
            _, entries = batches[0]
            found = [(entry_id, fields["e"]) for entry_id, fields in entries if "e" in fields]
            store.ingest([e for _, e in found], entries[-1][0], [entry_id for entry_id, _ in found])
        except asyncio.CancelledError:
            raise
        except Exception:
            log.warning("event writer error; retrying")
            await asyncio.sleep(1)
