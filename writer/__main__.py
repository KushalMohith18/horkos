import asyncio
import logging

import redis.asyncio as aioredis

from admin import event_writer
from admin.store import Store
from common import config
from writer import audit_copy


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    redis = aioredis.from_url(config.redis_url(), decode_responses=True, **config.redis_tls())
    store = Store()
    try:
        await asyncio.gather(event_writer.run(redis, store), audit_copy.run(store))
    finally:
        store.close()
        await redis.aclose()


if __name__ == "__main__":
    asyncio.run(main())
