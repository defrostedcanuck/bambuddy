"""Signed outgoing webhooks (#4144): the signature, the headers, the retries.

A webhook provider with a signing secret sends X-Bambuddy-Event-Id,
X-Bambuddy-Timestamp and X-Bambuddy-Signature (v1= hex HMAC-SHA256 of
"{timestamp}.{raw body}"). One without one sends exactly what it sent before.
"""

import hashlib
import hmac
import json
import logging
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from backend.app.services import webhook_signing
from backend.app.services.notification_service import NotificationService
from backend.app.services.webhook_signing import (
    EVENT_ID_HEADER,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    compute_signature,
    encrypt_secret,
    generate_secret,
    verify_signature,
)

SECRET = "whsec_test-secret"
CONFIG = {"webhook_url": "https://hooks.example/bambuddy", "payload_format": "generic"}


def _response(status: int) -> MagicMock:
    response = MagicMock()
    response.status_code = status
    response.text = ""
    response.headers = {}
    return response


def _client(*results) -> AsyncMock:
    client = AsyncMock()
    client.post = AsyncMock(side_effect=list(results))
    return client


async def _send(service, client, **kwargs):
    with (
        patch.object(service, "_get_client", AsyncMock(return_value=client)),
        patch("backend.app.services.notification_service.asyncio.sleep", AsyncMock()) as sleep,
    ):
        result = await service._send_webhook(CONFIG, "Title", "Message", event_type="print_complete", **kwargs)
    return result, sleep


class TestSignature:
    def test_it_is_the_hmac_of_timestamp_dot_body(self):
        body = b'{"a":1}'
        expected = hmac.new(SECRET.encode(), b"1700000000." + body, hashlib.sha256).hexdigest()

        assert compute_signature(SECRET, 1700000000, body) == f"v1={expected}"

    def test_a_receiver_accepts_it_and_refuses_changes(self):
        body = b'{"event":"print_complete"}'
        headers = webhook_signing.signature_headers(SECRET, "evt-1", body, timestamp=1700000000)

        def check(**overrides):
            args = {
                "secret": SECRET,
                "body": body,
                "timestamp": headers[TIMESTAMP_HEADER],
                "signature": headers[SIGNATURE_HEADER],
                "now": 1700000060,
            }
            return verify_signature(**{**args, **overrides})

        assert check()
        assert not check(body=b'{"event":"print_failed"}')
        assert not check(secret="whsec_other")
        assert not check(timestamp="1700000001")
        assert not check(now=1700000000 + 301)  # replayed too late
        assert headers[EVENT_ID_HEADER] == "evt-1"

    def test_a_secret_is_long_random_and_stored_encrypted(self):
        one, two = generate_secret(), generate_secret()

        assert one != two
        assert one.startswith("whsec_") and len(one) > 40
        assert webhook_signing.decrypt_secret(encrypt_secret(one)) == one


class TestSignedDelivery:
    async def test_the_posted_bytes_carry_a_valid_signature(self):
        service = NotificationService()
        client = _client(_response(200))

        (ok, _), _sleep = await _send(service, client, signing_secret=SECRET, event_id="evt-42")

        assert ok is True
        kwargs = client.post.await_args.kwargs
        body, headers = kwargs["content"], kwargs["headers"]
        assert "json" not in kwargs
        assert json.loads(body)["event"] == "print_complete"
        assert headers[EVENT_ID_HEADER] == "evt-42"
        assert headers["Content-Type"] == "application/json"
        assert verify_signature(SECRET, body, headers[TIMESTAMP_HEADER], headers[SIGNATURE_HEADER])

    async def test_an_unsigned_webhook_is_sent_as_before(self):
        service = NotificationService()
        client = _client(_response(503))

        (ok, _), sleep = await _send(service, client)

        assert ok is False
        assert client.post.await_count == 1  # not retried: no event id to drop a repeat by
        kwargs = client.post.await_args.kwargs
        assert "json" in kwargs and "content" not in kwargs
        assert not any(h.startswith("X-Bambuddy") for h in kwargs["headers"])
        sleep.assert_not_awaited()

    @pytest.mark.parametrize(
        "first",
        [_response(503), _response(429), httpx.ConnectError("refused")],
        ids=["5xx", "429", "unreachable"],
    )
    async def test_a_retry_keeps_the_event_id_and_signs_again(self, first):
        service = NotificationService()
        client = _client(first, _response(204))

        (ok, _), sleep = await _send(service, client, signing_secret=SECRET, event_id="evt-7")

        assert ok is True
        assert client.post.await_count == 2
        calls = [c.kwargs for c in client.post.await_args_list]
        assert [c["headers"][EVENT_ID_HEADER] for c in calls] == ["evt-7", "evt-7"]
        assert calls[0]["content"] == calls[1]["content"]
        for call in calls:
            headers = call["headers"]
            assert verify_signature(SECRET, call["content"], headers[TIMESTAMP_HEADER], headers[SIGNATURE_HEADER])
        sleep.assert_awaited_once_with(1.0)

    async def test_a_refusal_is_not_retried(self):
        service = NotificationService()
        client = _client(_response(401))

        (ok, message), sleep = await _send(service, client, signing_secret=SECRET)

        assert ok is False
        assert "401" in message
        assert client.post.await_count == 1
        sleep.assert_not_awaited()

    async def test_it_gives_up_after_three_attempts(self):
        service = NotificationService()
        client = _client(_response(500), _response(502), _response(503))

        (ok, _), sleep = await _send(service, client, signing_secret=SECRET)

        assert ok is False
        assert client.post.await_count == 3
        assert [c.args for c in sleep.await_args_list] == [(1.0,), (3.0,)]

    async def test_without_an_event_id_one_is_made(self):
        service = NotificationService()
        client = _client(_response(200))

        await _send(service, client, signing_secret=SECRET)

        assert len(client.post.await_args.kwargs["headers"][EVENT_ID_HEADER]) == 36


class TestProviders:
    async def test_every_webhook_of_one_event_gets_the_same_event_id(self, caplog):
        service = NotificationService()

        def provider(pid: int, secret: str | None):
            p = MagicMock()
            p.id, p.name, p.provider_type = pid, f"hook{pid}", "webhook"
            p.config = json.dumps(CONFIG)
            p.attach_photo, p.photo_skip_events = False, []
            p.quiet_hours_enabled, p.daily_digest_enabled = False, False
            p.webhook_signing_secret = encrypt_secret(secret) if secret else None
            return p

        signed, unsigned = provider(1, SECRET), provider(2, None)
        client = AsyncMock()
        client.post = AsyncMock(return_value=_response(200))
        caplog.set_level(logging.DEBUG)
        with (
            patch.object(service, "_get_client", AsyncMock(return_value=client)),
            patch.object(service, "_update_provider_status", AsyncMock()),
            patch.object(service, "_log_notification", AsyncMock()),
        ):
            await service._send_to_providers([signed, signed, unsigned], "T", "M", MagicMock(), "print_complete")

        calls = [c.kwargs for c in client.post.await_args_list]
        assert len(calls) == 3
        assert calls[0]["headers"][EVENT_ID_HEADER] == calls[1]["headers"][EVENT_ID_HEADER]
        assert EVENT_ID_HEADER not in calls[2]["headers"]
        assert SECRET not in caplog.text
