"""A webhook provider's signing secret through the API (#4144).

The secret is made by Bambuddy, shown once in the response that made it, kept
encrypted, and afterwards only reported as set or not. Making a new one
replaces the old one; removing it stops the signing.
"""

import json
import logging
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import select

from backend.app.models.notification import NotificationProvider
from backend.app.services.notification_service import notification_service
from backend.app.services.webhook_signing import (
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    decrypt_secret,
    verify_signature,
)

pytestmark = [pytest.mark.asyncio, pytest.mark.integration]


async def _provider(async_client, provider_type: str = "webhook") -> int:
    config = (
        {"webhook_url": "https://hooks.example/x", "payload_format": "generic"}
        if provider_type == "webhook"
        else {"server": "https://ntfy.example", "topic": "t"}
    )
    response = await async_client.post(
        "/api/v1/notifications/",
        json={"name": f"{provider_type} hook", "provider_type": provider_type, "config": config},
    )
    assert response.status_code == 200, response.text
    return response.json()["id"]


async def _stored(db_session, provider_id: int) -> str | None:
    db_session.expire_all()
    return await db_session.scalar(
        select(NotificationProvider.webhook_signing_secret).where(NotificationProvider.id == provider_id)
    )


async def test_the_secret_is_shown_once_and_stored_encrypted(async_client, db_session, caplog):
    provider_id = await _provider(async_client)
    caplog.set_level(logging.DEBUG)

    made = await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")

    assert made.status_code == 200, made.text
    secret = made.json()["signing_secret"]
    assert secret.startswith("whsec_")
    stored = await _stored(db_session, provider_id)
    assert stored != secret
    assert decrypt_secret(stored) == secret
    shown = await async_client.get(f"/api/v1/notifications/{provider_id}")
    assert shown.json()["has_signing_secret"] is True
    assert secret not in shown.text
    listed = await async_client.get("/api/v1/notifications/")
    assert secret not in listed.text
    assert secret not in caplog.text


async def test_a_new_secret_replaces_the_old_one(async_client, db_session):
    provider_id = await _provider(async_client)

    first = (await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")).json()["signing_secret"]
    second = (await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")).json()["signing_secret"]

    assert first != second
    assert decrypt_secret(await _stored(db_session, provider_id)) == second


async def test_removing_it_stops_the_signing(async_client, db_session):
    provider_id = await _provider(async_client)
    await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")

    removed = await async_client.delete(f"/api/v1/notifications/{provider_id}/signing-secret")

    assert removed.status_code == 200
    assert removed.json()["has_signing_secret"] is False
    assert await _stored(db_session, provider_id) is None


async def test_only_a_webhook_has_one(async_client):
    provider_id = await _provider(async_client, "ntfy")

    response = await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")

    assert response.status_code == 400
    assert (await async_client.get(f"/api/v1/notifications/{provider_id}")).json()["has_signing_secret"] is False


async def test_another_type_drops_it(async_client, db_session):
    provider_id = await _provider(async_client)
    await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")

    changed = await async_client.patch(
        f"/api/v1/notifications/{provider_id}",
        json={"provider_type": "ntfy", "config": {"server": "https://ntfy.example", "topic": "t"}},
    )

    assert changed.status_code == 200, changed.text
    assert changed.json()["has_signing_secret"] is False
    assert await _stored(db_session, provider_id) is None


async def test_a_new_url_keeps_it(async_client, db_session):
    provider_id = await _provider(async_client)
    await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")

    changed = await async_client.patch(
        f"/api/v1/notifications/{provider_id}",
        json={"config": {"webhook_url": "https://hooks.example/new", "payload_format": "generic"}},
    )

    assert changed.status_code == 200, changed.text
    assert changed.json()["has_signing_secret"] is True


async def test_the_test_button_sends_a_signed_delivery(async_client):
    provider_id = await _provider(async_client)
    secret = (await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")).json()["signing_secret"]
    response = MagicMock()
    response.status_code = 200
    client = AsyncMock()
    client.post = AsyncMock(return_value=response)

    with patch.object(notification_service, "_get_client", AsyncMock(return_value=client)):
        tested = await async_client.post(f"/api/v1/notifications/{provider_id}/test")

    assert tested.json()["success"] is True, tested.text
    sent = client.post.await_args.kwargs
    assert json.loads(sent["content"])["event"] == "test"
    assert verify_signature(
        secret, sent["content"], sent["headers"][TIMESTAMP_HEADER], sent["headers"][SIGNATURE_HEADER]
    )


async def test_the_dialog_test_of_a_saved_webhook_is_signed(async_client):
    provider_id = await _provider(async_client)
    secret = (await async_client.post(f"/api/v1/notifications/{provider_id}/signing-secret")).json()["signing_secret"]
    response = MagicMock()
    response.status_code = 200
    client = AsyncMock()
    client.post = AsyncMock(return_value=response)

    with patch.object(notification_service, "_get_client", AsyncMock(return_value=client)):
        tested = await async_client.post(
            "/api/v1/notifications/test-config",
            json={
                "provider_type": "webhook",
                "provider_id": provider_id,
                "config": {"webhook_url": "https://hooks.example/x", "payload_format": "generic"},
            },
        )

    assert tested.json()["success"] is True, tested.text
    sent = client.post.await_args.kwargs
    assert verify_signature(
        secret, sent["content"], sent["headers"][TIMESTAMP_HEADER], sent["headers"][SIGNATURE_HEADER]
    )
