"""GET /admin/v1/events/{id} returns the claim an event took, company-scoped, #65. In process with fakeredis."""
from tests.test_admin_events import PREFIX, app, as_user, client, ev, store  # noqa: F401 (fixtures)


async def test_event_detail_returns_its_own_company_claim(store, app, client, pg):  # noqa: F811
    claim_id = pg.query("INSERT INTO claims (company, kind, reference, state) VALUES "
                        "('acme', 'payment', 'pay-65', 'claimed') RETURNING id")[0][0]
    store.ingest([ev(id="e1", company="acme", snapshot={"claim_kind": "payment", "claim_reference": "pay-65"})], "9-0")
    as_user(app, role="viewer")
    body = (await client.get(f"{PREFIX}/events/e1")).json()
    assert body["claim"] == {"id": claim_id, "kind": "payment", "state": "claimed"}


async def test_claim_of_another_company_is_not_returned(store, app, client, pg):  # noqa: F811
    pg.query("INSERT INTO claims (company, kind, reference, state) VALUES ('globex', 'payment', 'pay-65', 'claimed') "
             "RETURNING id")
    store.ingest([ev(id="e1", company="acme", snapshot={"claim_kind": "payment", "claim_reference": "pay-65"})], "9-0")
    as_user(app, role="viewer")
    assert (await client.get(f"{PREFIX}/events/e1")).json()["claim"] is None


async def test_event_without_claim_keys_returns_null(store, app, client):  # noqa: F811
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, role="viewer")
    assert (await client.get(f"{PREFIX}/events/e1")).json()["claim"] is None
