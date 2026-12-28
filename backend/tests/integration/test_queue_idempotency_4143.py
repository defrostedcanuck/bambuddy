"""Idempotency-Key on the queue-creating routes, and external_ref (#4143).

A client whose request timed out after Bambuddy accepted it can send it again
with the same Idempotency-Key and get the first response back instead of a
second queue item (a second physical print). external_ref is the client's own
id for the job, returned and filterable, so it can find the job again.
"""

import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import func, select, update

from backend.app.core.auth import generate_api_key
from backend.app.models.api_key import APIKey
from backend.app.models.idempotency_key import IdempotencyKey
from backend.app.models.print_batch import PrintBatch
from backend.app.models.print_queue import PrintQueueItem
from backend.app.services.mqtt_relay import mqtt_relay
from backend.app.services.notification_service import notification_service

pytestmark = [pytest.mark.asyncio, pytest.mark.integration]


async def _key(db_session, name: str = "idem") -> dict[str, str]:
    full_key, key_hash, key_prefix = generate_api_key()
    db_session.add(
        APIKey(name=name, key_hash=key_hash, key_prefix=key_prefix, user_id=None, can_queue=True, can_read_status=True)
    )
    await db_session.commit()
    return {"X-API-Key": full_key}


async def _count(db_session, model=PrintQueueItem) -> int:
    return await db_session.scalar(select(func.count()).select_from(model))


@pytest.fixture
async def job(printer_factory, archive_factory):
    printer = await printer_factory()
    archive = await archive_factory(printer.id)
    return {"printer_id": printer.id, "archive_id": archive.id}


class TestQueueAdd:
    async def test_a_repeat_answers_with_the_first_response_and_queues_once(self, async_client, db_session, job):
        headers = {"Idempotency-Key": "order-17-attempt"}

        first = await async_client.post("/api/v1/queue/", json=job, headers=headers)
        again = await async_client.post("/api/v1/queue/", json=job, headers=headers)

        assert first.status_code == 200, first.text
        assert again.status_code == 200, again.text
        assert again.json() == first.json()
        assert again.headers["Idempotent-Replayed"] == "true"
        assert "Idempotent-Replayed" not in first.headers
        assert await _count(db_session) == 1

    async def test_the_same_request_in_another_key_order_is_a_repeat(self, async_client, db_session, job):
        headers = {"Idempotency-Key": "k-order"}
        reordered = dict(reversed(list(job.items())))

        first = await async_client.post("/api/v1/queue/", json=job, headers=headers)
        again = await async_client.post("/api/v1/queue/", json=reordered, headers=headers)

        assert again.status_code == 200
        assert again.json()["id"] == first.json()["id"]
        assert await _count(db_session) == 1

    async def test_the_same_key_with_another_request_is_refused(self, async_client, db_session, job):
        headers = {"Idempotency-Key": "k-reused"}
        await async_client.post("/api/v1/queue/", json=job, headers=headers)

        other = await async_client.post("/api/v1/queue/", json={**job, "label": "something else"}, headers=headers)

        assert other.status_code == 422
        assert "different request" in other.json()["detail"]
        assert await _count(db_session) == 1

    async def test_without_the_header_every_request_queues(self, async_client, db_session, job):
        await async_client.post("/api/v1/queue/", json=job)
        await async_client.post("/api/v1/queue/", json=job)

        assert await _count(db_session) == 2
        assert await _count(db_session, IdempotencyKey) == 0

    async def test_a_failed_request_frees_its_key(self, async_client, db_session, job):
        headers = {"Idempotency-Key": "k-retry-after-fix"}

        missing = await async_client.post("/api/v1/queue/", json={**job, "archive_id": 999999}, headers=headers)
        fixed = await async_client.post("/api/v1/queue/", json=job, headers=headers)

        assert missing.status_code == 404
        assert fixed.status_code == 200, fixed.text
        assert await _count(db_session) == 1

    async def test_keys_belong_to_their_api_key(self, async_client, db_session, job):
        headers = {"Idempotency-Key": "shared-name"}

        one = await async_client.post("/api/v1/queue/", json=job, headers={**headers, **await _key(db_session, "a")})
        two = await async_client.post("/api/v1/queue/", json=job, headers={**headers, **await _key(db_session, "b")})

        assert one.status_code == two.status_code == 200
        assert one.json()["id"] != two.json()["id"]
        assert await _count(db_session) == 2

    async def test_an_expired_key_queues_again(self, async_client, db_session, job):
        headers = {"Idempotency-Key": "k-old"}
        first = await async_client.post("/api/v1/queue/", json=job, headers=headers)
        await db_session.execute(
            update(IdempotencyKey).values(
                created_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=25)
            )
        )
        await db_session.commit()

        again = await async_client.post("/api/v1/queue/", json=job, headers=headers)

        assert again.status_code == 200
        assert again.json()["id"] != first.json()["id"]
        assert "Idempotent-Replayed" not in again.headers
        assert await _count(db_session) == 2

    async def test_a_request_still_running_answers_409(self, async_client, db_session, job):
        from backend.app.schemas.print_queue import PrintQueueItemCreate
        from backend.app.services.idempotency import request_hash

        db_session.add(
            IdempotencyKey(
                scope="anonymous",
                key="k-running",
                request_hash=request_hash("queue.add", PrintQueueItemCreate(**job)),
                created_at=datetime.now(timezone.utc).replace(tzinfo=None),
            )
        )
        await db_session.commit()

        response = await async_client.post("/api/v1/queue/", json=job, headers={"Idempotency-Key": "k-running"})

        assert response.status_code == 409
        assert response.headers["Retry-After"] == "1"
        assert await _count(db_session) == 0

    async def test_concurrent_requests_with_one_key_reserve_it_once(self, tmp_path):
        """Each request on its own connection, as in production. The test
        client's in-memory database is one shared connection, which cannot show
        two transactions racing, so this runs the reservation directly."""
        from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

        from backend.app.schemas.print_queue import PrintQueueItemCreate
        from backend.app.services import idempotency
        from backend.app.services.idempotency import IdempotentRequest

        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'race.db'}", connect_args={"timeout": 30})
        async with engine.begin() as conn:
            await conn.run_sync(lambda c: IdempotencyKey.__table__.create(c))
        sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        payload = PrintQueueItemCreate(printer_id=1, archive_id=1)

        async def one():
            async with sessions() as db:
                request = IdempotentRequest(key="k-race", scope="api_key:1", db=db)
                try:
                    await idempotency.begin(request, "queue.add", payload)
                except Exception as exc:
                    return getattr(exc, "status_code", exc)
                return request

        try:
            results = await asyncio.gather(*(one() for _ in range(8)))
            winners = [r for r in results if isinstance(r, IdempotentRequest)]
            assert len(winners) == 1, results
            assert [r for r in results if not isinstance(r, IdempotentRequest)] == [409] * 7

            # Once the winner stored its response, a repeat replays it.
            async with sessions() as db:
                winners[0].db = db
                await idempotency.complete(winners[0], {"id": 5})
                replay = await idempotency.begin(IdempotentRequest("k-race", "api_key:1", db), "queue.add", payload)
            assert replay.status_code == 200 and replay.body == b'{"id":5}'
        finally:
            await engine.dispose()

    @pytest.mark.parametrize("value", ["", "x" * 256, "naïve".encode()])
    async def test_a_malformed_key_is_refused(self, async_client, db_session, job, value):
        response = await async_client.post("/api/v1/queue/", json=job, headers={"Idempotency-Key": value})

        assert response.status_code == 400
        assert await _count(db_session) == 0


class TestExternalRef:
    async def test_it_is_stored_returned_and_filterable(self, async_client, db_session, job):
        mine = await async_client.post("/api/v1/queue/", json={**job, "external_ref": "pp-job-42"})
        await async_client.post("/api/v1/queue/", json={**job, "external_ref": "pp-job-43"})
        await async_client.post("/api/v1/queue/", json=job)

        assert mine.json()["external_ref"] == "pp-job-42"
        listed = await async_client.get("/api/v1/queue/", params={"external_ref": "pp-job-42"})
        assert [item["id"] for item in listed.json()] == [mine.json()["id"]]
        assert len((await async_client.get("/api/v1/queue/")).json()) == 3

    async def test_blank_is_none_and_too_long_is_refused(self, async_client, job):
        blank = await async_client.post("/api/v1/queue/", json={**job, "external_ref": "  "})
        long = await async_client.post("/api/v1/queue/", json={**job, "external_ref": "x" * 256})

        assert blank.json()["external_ref"] is None
        assert long.status_code == 422

    async def test_the_job_added_events_carry_it(self, async_client, job):
        notify, relay = AsyncMock(), AsyncMock()
        with (
            patch.object(notification_service, "on_queue_job_added", notify),
            patch.object(mqtt_relay, "on_queue_job_added", relay),
        ):
            await async_client.post("/api/v1/queue/", json={**job, "external_ref": "pp-job-7"})

        assert notify.await_args.kwargs["external_ref"] == "pp-job-7"
        assert relay.await_args.kwargs["external_ref"] == "pp-job-7"

    async def test_without_it_the_notification_has_no_variable(self, db_session):
        from backend.app.models.notification import NotificationProvider

        db_session.add(
            NotificationProvider(
                name="hook", provider_type="webhook", config='{"webhook_url": "https://x"}', on_queue_job_added=True
            )
        )
        await db_session.commit()
        sent = AsyncMock()
        with patch.object(notification_service, "_send_to_providers", sent):
            await notification_service.on_queue_job_added(job_name="a", target="P", db=db_session)
            await notification_service.on_queue_job_added(job_name="a", target="P", db=db_session, external_ref="pp-1")

        assert "external_ref" not in sent.await_args_list[0].kwargs["variables"]
        assert sent.await_args_list[1].kwargs["variables"]["external_ref"] == "pp-1"


class TestWebhookQueueAdd:
    async def test_a_repeat_answers_with_the_first_response(self, async_client, db_session, job):
        headers = {**await _key(db_session), "Idempotency-Key": "wh-1"}
        body = {**job, "external_ref": "pp-job-9"}

        first = await async_client.post("/api/v1/webhook/queue/add", json=body, headers=headers)
        again = await async_client.post("/api/v1/webhook/queue/add", json=body, headers=headers)

        assert first.status_code == 200, first.text
        assert first.json()["external_ref"] == "pp-job-9"
        assert again.json() == first.json()
        assert again.headers["Idempotent-Replayed"] == "true"
        assert await _count(db_session) == 1
        item = await db_session.get(PrintQueueItem, first.json()["id"])
        assert item.external_ref == "pp-job-9"

    async def test_one_key_on_two_endpoints_is_two_requests(self, async_client, db_session, job):
        headers = {**await _key(db_session), "Idempotency-Key": "wh-2"}

        await async_client.post("/api/v1/webhook/queue/add", json=job, headers=headers)
        other = await async_client.post("/api/v1/queue/", json=job, headers=headers)

        assert other.status_code == 422
        assert await _count(db_session) == 1

    async def test_the_queue_status_lists_it(self, async_client, db_session, job):
        headers = await _key(db_session)
        await async_client.post("/api/v1/webhook/queue/add", json={**job, "external_ref": "pp-3"}, headers=headers)

        status = await async_client.get("/api/v1/webhook/queue", headers=headers)

        assert status.json()[0]["items"][0]["external_ref"] == "pp-3"


class TestBatches:
    async def test_a_repeat_answers_with_the_first_batch(self, async_client, db_session):
        headers = {"Idempotency-Key": "batch-1"}

        first = await async_client.post("/api/v1/queue/batches", json={"name": "Order 5"}, headers=headers)
        again = await async_client.post("/api/v1/queue/batches", json={"name": "Order 5"}, headers=headers)

        assert first.status_code == 200, first.text
        assert again.json()["id"] == first.json()["id"]
        assert again.headers["Idempotent-Replayed"] == "true"
        assert await _count(db_session, PrintBatch) == 1
