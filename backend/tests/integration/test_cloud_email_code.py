"""POST /cloud/email-code: "email me a code" sign-in, with mocked transports.

Same auth as /cloud/login (CLOUD_AUTH), capped per address, and the code it
sends is completed by the unchanged /cloud/verify.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from httpx import AsyncClient

from backend.app.services import bambu_cloud as bc
from backend.app.services.bambu_cloud import EMAIL_CODE_UNAVAILABLE_MESSAGE, BambuCloudService

PATH = "/api/v1/cloud/email-code"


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


def _service_answering(response, calls: list):
    def factory(*args, **kwargs):
        service = BambuCloudService(*args, **kwargs, client=MagicMock(spec=httpx.AsyncClient))
        service._client.post = AsyncMock(return_value=response)
        calls.append(service._client.post)
        return service

    return factory


async def _post(client: AsyncClient, email: str = "user@example.com", **kw):
    return await client.post(PATH, json={"email": email, "region": "global"}, **kw)


@pytest.mark.asyncio
@pytest.mark.integration
async def test_success_moves_to_the_code_step(async_client: AsyncClient):
    calls: list = []
    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch("backend.app.api.routes.cloud.BambuCloudService", new=_service_answering(_response(200), calls)),
    ):
        response = await _post(async_client)

    assert response.status_code == 200, response.text
    data = response.json()
    assert data["needs_verification"] is True
    assert data["verification_type"] == "email"
    assert data["success"] is False
    assert calls[0].call_args.kwargs["json"] == {"email": "user@example.com", "type": "codeLogin"}


@pytest.mark.asyncio
@pytest.mark.integration
@pytest.mark.parametrize(
    ("status", "body", "reason"),
    [
        (418, {"captchaId": "abc", "error": "We need you to confirm you are not a robot"}, "captcha"),
        (400, {"error": "verification required"}, "email_code_unavailable"),
    ],
)
async def test_refusal_says_to_use_the_official_page(async_client: AsyncClient, status, body, reason):
    calls: list = []
    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch("backend.app.api.routes.cloud.BambuCloudService", new=_service_answering(_response(status, body), calls)),
    ):
        response = await _post(async_client)

    assert response.status_code == 200, response.text
    data = response.json()
    assert data["needs_verification"] is False
    assert data["reason"] == reason
    assert data["message"] == EMAIL_CODE_UNAVAILABLE_MESSAGE


@pytest.mark.asyncio
@pytest.mark.integration
async def test_unreachable_cloud_is_a_bad_gateway(async_client: AsyncClient):
    def factory(*args, **kwargs):
        service = BambuCloudService(*args, **kwargs, client=MagicMock(spec=httpx.AsyncClient))
        service._client.post = AsyncMock(side_effect=httpx.ConnectError("Network is unreachable"))
        return service

    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch("backend.app.api.routes.cloud.BambuCloudService", new=factory),
    ):
        response = await _post(async_client)

    assert response.status_code == 502


@pytest.mark.asyncio
@pytest.mark.integration
async def test_requires_sign_in_when_auth_is_enabled(async_client: AsyncClient):
    calls: list = []
    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=True),
        patch("backend.app.api.routes.cloud.BambuCloudService", new=_service_answering(_response(200), calls)),
    ):
        response = await _post(async_client)

    assert response.status_code == 401
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.integration
async def test_requires_cloud_auth_permission(async_client: AsyncClient):
    """A signed-in user without cloud:auth is refused, as on /cloud/login."""
    from sqlalchemy import text

    from backend.app.core.auth import create_access_token, get_password_hash
    from backend.app.core.database import async_session
    from backend.app.models.group import Group
    from backend.app.models.user import User

    async with async_session() as db:
        group = Group(name="SettingsReadersEmailCode", permissions=["settings:read"])
        user = User(username="emailcodeuser", password_hash=get_password_hash("testpass123"), role="user")
        db.add_all([group, user])
        await db.commit()
        await db.refresh(group)
        await db.refresh(user)
        await db.execute(
            text("INSERT INTO user_groups (user_id, group_id) VALUES (:uid, :gid)"),
            {"uid": user.id, "gid": group.id},
        )
        await db.commit()
    token = create_access_token(data={"sub": "emailcodeuser"})

    calls: list = []
    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=True),
        patch("backend.app.api.routes.cloud.BambuCloudService", new=_service_answering(_response(200), calls)),
    ):
        response = await _post(async_client, headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 403
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.integration
async def test_rate_limited_per_address(async_client: AsyncClient):
    calls: list = []
    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch("backend.app.api.routes.cloud.BambuCloudService", new=_service_answering(_response(200), calls)),
    ):
        for _ in range(3):
            assert (await _post(async_client, "User@Example.com")).status_code == 200
        limited = await _post(async_client, "user@example.com")
        other = await _post(async_client, "someone-else@example.com")

    assert limited.status_code == 429
    assert "Too many" in limited.json()["detail"]
    assert len(calls) == 4  # three for the first address, one for the other
    assert other.status_code == 200


@pytest.mark.asyncio
@pytest.mark.integration
async def test_code_sign_in_stores_expiry_and_status_reports_it(async_client: AsyncClient):
    """/cloud/verify with the emailed code stores Bambu's expiresIn; /cloud/status
    exposes the expiry (never the token) and flags it a week ahead."""
    from datetime import datetime, timezone

    login = _response(200, {"accessToken": "tok-secret", "refreshToken": "r", "expiresIn": 90 * 86400})

    def factory(*args, **kwargs):
        service = BambuCloudService(*args, **kwargs, client=MagicMock(spec=httpx.AsyncClient))
        service._client.post = AsyncMock(return_value=login)
        return service

    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch("backend.app.api.routes.cloud.BambuCloudService", new=factory),
    ):
        verify = await async_client.post(
            "/api/v1/cloud/verify", json={"email": "user@example.com", "code": "123456", "region": "global"}
        )
    assert verify.status_code == 200 and verify.json()["success"] is True

    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch.object(BambuCloudService, "validate_token", new=AsyncMock(return_value=True)),
    ):
        status = await async_client.get("/api/v1/cloud/status")

    data = status.json()
    assert "tok-secret" not in status.text
    expires = datetime.fromisoformat(data["token_expires_at"].replace("Z", "+00:00"))
    days = (expires - datetime.now(timezone.utc)).total_seconds() / 86400
    assert 89 < days <= 90
    assert data["token_expires_soon"] is False

    # A pasted token has no known expiry and must not inherit the old one.
    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch.object(BambuCloudService, "get_user_profile", new=AsyncMock(return_value={})),
    ):
        assert (await async_client.post("/api/v1/cloud/token", json={"access_token": "other"})).status_code == 200
    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch.object(BambuCloudService, "validate_token", new=AsyncMock(return_value=True)),
    ):
        assert (await async_client.get("/api/v1/cloud/status")).json()["token_expires_at"] is None


@pytest.mark.asyncio
@pytest.mark.integration
async def test_status_warns_a_week_before_expiry(async_client: AsyncClient, db_session):
    from datetime import datetime, timedelta, timezone

    from backend.app.api.routes.cloud import store_token

    await store_token(
        db_session, "tok", "user@example.com", "global", None, expires_at=datetime.now(timezone.utc) + timedelta(days=5)
    )
    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch.object(BambuCloudService, "validate_token", new=AsyncMock(return_value=True)),
    ):
        data = (await async_client.get("/api/v1/cloud/status")).json()
    assert data["token_expires_soon"] is True
