"""Single consumer of the Redis stream keys.EVENTS into SQLite.

The stream position is stored in the same transaction as the rows, so a restart neither loses nor repeats events.
Errors are logged without record content and retried.
"""
import asyncio
import logging

from common import keys

log = logging.getLogger("admin.event_writer")


async def run(redis, store) -> None:
    while True:
        try:
            batches = await redis.xread({keys.EVENTS: store.position()}, count=200, block=1000)
            if not batches:
                continue
            _, entries = batches[0]
            records = [fields["e"] for _, fields in entries if "e" in fields]
            async with store.lock:
                store.ingest(records, entries[-1][0])
        except asyncio.CancelledError:
            raise
        except Exception:
            log.warning("event writer error; retrying")
            await asyncio.sleep(1)
