"""Single consumer of the Redis stream keys.EVENTS into PostgreSQL.

The stream position is stored in the same transaction as the rows, so a restart neither loses nor repeats events.
Stored entries are trimmed from the stream, or the gateway would hit its backlog limit and refuse requests.
Errors are logged without record content and retried. Runs as its own service (writer/), one active copy at a time.
"""
import asyncio
import logging

from admin import notify
from common import config, keys
from common.events import Event

log = logging.getLogger("admin.event_writer")
# Warned once when the stream reaches this length, before the gateway stops accepting decisions at its own limit.
WARN_BACKLOG = int(config.env("HORKOS_BACKLOG_WARN", "8000"))


async def run(redis, store) -> None:
    warned = False
    while True:
        try:
            # before the lead check: a standby or a database outage must still show a growing backlog
            backlog = await redis.xlen(keys.EVENTS)
            if backlog >= WARN_BACKLOG and not warned:
                log.warning("event backlog %d reached the warning level %d", backlog, WARN_BACKLOG)
            warned = backlog >= WARN_BACKLOG
            if not store.lead():  # standby copy: waits until the active one stops
                await asyncio.sleep(1)
                continue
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
            for _, record in found:  # after the commit: a retried batch is never re-read, so no alert is sent twice
                try:
                    event = Event.model_validate_json(record)
                except ValueError:
                    continue  # the store already skipped and logged this record
                if event.company is not None:  # outcomes too: RESPONSE_LEAK is added after the decision; dispatch dedups by id
                    notify.dispatch(event.company, event)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.warning("event writer error; retrying")
            await asyncio.sleep(1)
