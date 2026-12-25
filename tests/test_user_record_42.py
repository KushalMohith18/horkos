"""The gateway records the user and company of each verified token (issue #42, lane-b). In process, fakeredis.

The record comes only from the verified token: a company named in a header or the body changes nothing, and an
existing record is never overwritten by another company.
"""
from common import keys
from common.init_secrets import _keypair


async def test_gateway_records_user_and_company_from_the_verified_token(client, token, redis):
    headers = {"Authorization": f"Bearer {token(user='u-acme-c1', company='acme')}", "X-Company": "globex"}

    await client.get("/orders", headers=headers)

    assert await redis.hget(keys.user("u-acme-c1"), "company") == "acme"


async def test_another_company_cannot_overwrite_the_recorded_company(client, token, redis):
    await client.get("/orders", headers={"Authorization": f"Bearer {token(user='u-shared-1', company='acme')}"})

    await client.get("/orders", headers={"Authorization": f"Bearer {token(user='u-shared-1', company='globex')}"})

    assert await redis.hget(keys.user("u-shared-1"), "company") == "acme"


async def test_an_unverified_token_records_nothing(client, token, redis):
    forged = _keypair()[0]  # signed by a key the gateway does not trust
    await client.get("/orders", headers={"Authorization": f"Bearer {token(user='u-ghost-9', company='acme', key=forged)}"})

    assert await redis.exists(keys.user("u-ghost-9")) == 0
