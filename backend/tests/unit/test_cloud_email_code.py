"""BambuCloudService.request_email_code: ask Bambu to email a sign-in code.

Transports are mocked; nothing here reaches Bambu.
"""

from __future__ import annotations

import logging
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from backend.app.services import bambu_cloud as bc
from backend.app.services.bambu_cloud import (
    BAMBU_API_BASE,
    BAMBU_API_BASE_CN,
    EMAIL_CODE_UNAVAILABLE_MESSAGE,
    BambuCloudError,
    BambuCloudService,
)

_CAPTCHA_BODY = {"captchaId": "3f2a9c1e64b04d7f", "error": "We need you to confirm you are not a robot"}


@pytest.fixture(autouse=True)
def _clear_captcha_cooloff():
    bc._captcha_blocked_until.clear()
    yield
    bc._captcha_blocked_until.clear()


def _response(status_code: int, body: object | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json = MagicMock(return_value=body if body is not None else {})
    resp.text = "{}"
    return resp


def _service(response, region: str = "global") -> BambuCloudService:
    svc = BambuCloudService(region=region, client=MagicMock(spec=httpx.AsyncClient))
    svc._client.post = AsyncMock(return_value=response)
    return svc


@pytest.mark.asyncio
async def test_sends_the_ha_bambulab_request_without_a_password():
    svc = _service(_response(200))

    result = await svc.request_email_code("user@example.com")

    svc._client.post.assert_awaited_once()
    args, kwargs = svc._client.post.call_args
    assert args[0] == f"{BAMBU_API_BASE}/v1/user-service/user/sendemail/code"
    assert kwargs["json"] == {"email": "user@example.com", "type": "codeLogin"}
    assert "password" not in kwargs["json"]
    assert result["needs_verification"] is True
    assert result["verification_type"] == "email"
    assert result["success"] is False
    assert result.get("reason") is None


@pytest.mark.asyncio
async def test_uses_the_region_api_base():
    svc = _service(_response(200), region="china")
    await svc.request_email_code("user@example.com")
    assert svc._client.post.call_args.args[0].startswith(BAMBU_API_BASE_CN)


@pytest.mark.asyncio
async def test_a_refusal_points_to_the_official_sign_in_page(caplog):
    svc = _service(_response(400, {"code": 2, "error": "user@example.com needs verification"}))

    with caplog.at_level(logging.DEBUG):
        result = await svc.request_email_code("user@example.com")

    assert result["needs_verification"] is False
    assert result["reason"] == "email_code_unavailable"
    assert result["message"] == EMAIL_CODE_UNAVAILABLE_MESSAGE
    assert "official Bambu Lab sign-in page" in result["message"]
    assert "user@example.com" not in caplog.text


@pytest.mark.asyncio
async def test_a_captcha_is_not_worked_around():
    svc = _service(_response(418, _CAPTCHA_BODY))

    result = await svc.request_email_code("user@example.com")

    assert result["reason"] == "captcha"
    assert result["needs_verification"] is False
    assert result["message"] == EMAIL_CODE_UNAVAILABLE_MESSAGE
    # The cool-off holds the next request locally.
    second = _service(_response(200))
    again = await second.request_email_code("user@example.com")
    second._client.post.assert_not_awaited()
    assert again["reason"] == "captcha"


@pytest.mark.asyncio
async def test_an_unreachable_cloud_raises():
    svc = BambuCloudService(client=MagicMock(spec=httpx.AsyncClient))
    svc._client.post = AsyncMock(side_effect=httpx.ConnectError("Network is unreachable"))
    with pytest.raises(BambuCloudError):
        await svc.request_email_code("user@example.com")


def test_login_response_expires_in_sets_the_expiry():
    svc = BambuCloudService(client=MagicMock(spec=httpx.AsyncClient))
    svc._set_tokens({"accessToken": "t", "expiresIn": 7776000})
    assert svc.token_expiry is not None
    svc._set_tokens({"accessToken": "t"})
    assert svc.token_expiry is None
