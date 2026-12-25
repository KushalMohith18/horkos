import asyncio
import logging

from admin import event_writer
from admin.store import Store
from common import config
from writer import audit_copy


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    redis = config.redis_client(decode_responses=True)
    store = Store()
    try:
        await asyncio.gather(event_writer.run(redis, store), audit_copy.run(store))
    finally:
        store.close()
        await redis.aclose()


if __name__ == "__main__":
    asyncio.run(main())
