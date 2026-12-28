"""Bambu / Orca Cloud tokens on ``users`` are encrypted at rest.

Same Fernet scheme as the TOTP, OIDC and webhook secrets (``core.encryption``):
the column holds ``fernet:<ciphertext>``, ``User.cloud_token`` /
``User.orca_cloud_token`` decrypt on read and encrypt on write, and
``_migrate_encrypt_legacy_secrets`` encrypts rows written before this change.
"""

from unittest.mock import AsyncMock, patch

import pytest
from cryptography.fernet import Fernet
from httpx import AsyncClient
from sqlalchemy import select, text

import backend.app.core.encryption as enc_mod
from backend.app.core.auth import create_access_token, get_password_hash
from backend.app.models.group import Group
from backend.app.models.user import User

TOKEN = "bambu-secret-token-" + "x" * 480  # near the old VARCHAR(500) limit
ORCA_TOKEN = "orca-secret-jwt-" + "y" * 1200


def _set_key(monkeypatch, key: str | None = None) -> str:
    key = key or Fernet.generate_key().decode()
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", key)
    enc_mod._fernet_instance = None
    return key


def _patch_module_session(monkeypatch, db_session):
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from backend.app.core import database as db_mod

    factory = async_sessionmaker(db_session.bind, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(db_mod, "async_session", factory)


async def _raw_columns(db_session, user_id: int) -> tuple[str | None, str | None]:
    row = (
        await db_session.execute(
            text("SELECT cloud_token, orca_cloud_token FROM users WHERE id = :id"),
            {"id": user_id},
        )
    ).one()
    return row[0], row[1]


async def _make_user(db_session, username: str = "tokenuser", **kwargs) -> User:
    user = User(username=username, password_hash=get_password_hash("pass"), role="user", **kwargs)
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


@pytest.mark.asyncio
@pytest.mark.integration
async def test_round_trip_through_the_model(db_session, monkeypatch):
    _set_key(monkeypatch)
    user = await _make_user(db_session, cloud_token=TOKEN, orca_cloud_token=ORCA_TOKEN)

    raw_bambu, raw_orca = await _raw_columns(db_session, user.id)
    assert raw_bambu.startswith("fernet:") and TOKEN not in raw_bambu
    assert raw_orca.startswith("fernet:") and ORCA_TOKEN not in raw_orca

    fetched = (await db_session.execute(select(User).where(User.id == user.id))).scalar_one()
    assert fetched.cloud_token == TOKEN
    assert fetched.orca_cloud_token == ORCA_TOKEN

    fetched.cloud_token = None
    await db_session.commit()
    assert (await _raw_columns(db_session, user.id))[0] is None


@pytest.mark.asyncio
@pytest.mark.integration
async def test_store_token_route_helper_writes_ciphertext(db_session, monkeypatch):
    """store_token / clear_token use a Core UPDATE, bypassing the property."""
    from backend.app.api.routes.cloud import clear_token, store_token
    from backend.app.services.bambu_cloud_credentials import get_stored_token

    _set_key(monkeypatch)
    user = await _make_user(db_session)

    await store_token(db_session, TOKEN, "me@example.com", "global", user=user)
    raw_bambu, _ = await _raw_columns(db_session, user.id)
    assert raw_bambu.startswith("fernet:") and TOKEN not in raw_bambu

    refreshed = (await db_session.execute(select(User).where(User.id == user.id))).scalar_one()
    await db_session.refresh(refreshed)
    token, _, _ = await get_stored_token(db_session, refreshed)
    assert token == TOKEN

    await clear_token(db_session, refreshed)
    assert (await _raw_columns(db_session, user.id))[0] is None


@pytest.mark.asyncio
@pytest.mark.integration
async def test_orca_persist_helpers_write_ciphertext(db_session, monkeypatch):
    from backend.app.api.routes.orca_cloud import _load_credentials, _persist_rotated_tokens

    _set_key(monkeypatch)
    user = await _make_user(db_session)

    await _persist_rotated_tokens(db_session, user, ORCA_TOKEN, "refresh", None)
    _, raw_orca = await _raw_columns(db_session, user.id)
    assert raw_orca.startswith("fernet:") and ORCA_TOKEN not in raw_orca

    refreshed = (await db_session.execute(select(User).where(User.id == user.id))).scalar_one()
    await db_session.refresh(refreshed)
    assert (await _load_credentials(db_session, refreshed)).token == ORCA_TOKEN


@pytest.mark.asyncio
@pytest.mark.integration
async def test_migration_encrypts_existing_plaintext_once(db_session, monkeypatch):
    from backend.app.core.database import _migrate_encrypt_legacy_secrets

    _patch_module_session(monkeypatch, db_session)
    _set_key(monkeypatch)

    legacy = await _make_user(db_session, "legacy", _cloud_token_enc=TOKEN, _orca_cloud_token_enc=ORCA_TOKEN)
    empty = await _make_user(db_session, "empty")

    await _migrate_encrypt_legacy_secrets()

    raw_bambu, raw_orca = await _raw_columns(db_session, legacy.id)
    assert raw_bambu.startswith("fernet:") and TOKEN not in raw_bambu
    assert raw_orca.startswith("fernet:") and ORCA_TOKEN not in raw_orca
    assert await _raw_columns(db_session, empty.id) == (None, None)

    await db_session.refresh(legacy)
    assert legacy.cloud_token == TOKEN
    assert legacy.orca_cloud_token == ORCA_TOKEN

    # Idempotent: a second run leaves the ciphertext exactly as it was.
    await _migrate_encrypt_legacy_secrets()
    assert await _raw_columns(db_session, legacy.id) == (raw_bambu, raw_orca)


@pytest.mark.asyncio
@pytest.mark.integration
async def test_migration_leaves_plaintext_when_no_key(db_session, monkeypatch):
    from backend.app.core.database import _migrate_encrypt_legacy_secrets

    _patch_module_session(monkeypatch, db_session)
    monkeypatch.setattr(enc_mod, "_load_or_generate_key", lambda: (None, "none"))
    enc_mod._fernet_instance = None

    user = await _make_user(db_session, _cloud_token_enc=TOKEN)
    await _migrate_encrypt_legacy_secrets()
    assert (await _raw_columns(db_session, user.id))[0] == TOKEN
    await db_session.refresh(user)
    assert user.cloud_token == TOKEN  # legacy plaintext still reads back


@pytest.mark.asyncio
@pytest.mark.integration
async def test_wrong_key_raises_clear_error_without_leaking(db_session, monkeypatch):
    _set_key(monkeypatch)
    user = await _make_user(db_session, cloud_token=TOKEN)
    raw_bambu, _ = await _raw_columns(db_session, user.id)

    _set_key(monkeypatch)  # a different key
    fetched = (await db_session.execute(select(User).where(User.id == user.id))).scalar_one()
    await db_session.refresh(fetched)
    with pytest.raises(RuntimeError) as exc_info:
        _ = fetched.cloud_token
    message = str(exc_info.value)
    assert "MFA_ENCRYPTION_KEY" in message
    assert TOKEN not in message
    assert raw_bambu not in message


@pytest.mark.asyncio
@pytest.mark.integration
async def test_api_responses_do_not_contain_the_token(async_client: AsyncClient, db_session, monkeypatch, caplog):
    from backend.app.api.routes.cloud import store_token
    from backend.app.services.bambu_cloud import BambuCloudService

    _set_key(monkeypatch)
    group = Group(name="TokenCloud", permissions=["cloud:auth"])
    db_session.add(group)
    user = await _make_user(db_session, "apitokenuser")
    await db_session.execute(
        text("INSERT INTO user_groups (user_id, group_id) VALUES (:uid, :gid)"),
        {"uid": user.id, "gid": group.id},
    )
    await db_session.commit()
    await store_token(db_session, TOKEN, "me@example.com", "global", user=user)
    raw_bambu, _ = await _raw_columns(db_session, user.id)
    headers = {"Authorization": f"Bearer {create_access_token(data={'sub': 'apitokenuser'})}"}

    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=True),
        patch.object(BambuCloudService, "validate_token", AsyncMock(return_value=True)),
    ):
        for path in ("/api/v1/auth/me", "/api/v1/cloud/status"):
            resp = await async_client.get(path, headers=headers)
            assert resp.status_code == 200, (path, resp.text)
            assert TOKEN not in resp.text, path
            assert raw_bambu not in resp.text, path
            assert "fernet:" not in resp.text, path

    assert TOKEN not in caplog.text
    assert raw_bambu not in caplog.text


# --- Auth-disabled (global) tokens in settings + the Orca refresh token -------

REFRESH = "orca-refresh-" + "r" * 100  # near the old VARCHAR(128) limit


async def _raw_setting(db_session, key: str) -> str | None:
    row = (await db_session.execute(text("SELECT value FROM settings WHERE key = :k"), {"k": key})).first()
    return row[0] if row else None


async def _raw_refresh(db_session, user_id: int) -> str | None:
    row = (
        await db_session.execute(text("SELECT orca_cloud_refresh_token FROM users WHERE id = :id"), {"id": user_id})
    ).one()
    return row[0]


@pytest.mark.asyncio
@pytest.mark.integration
async def test_global_bambu_token_round_trip(db_session, monkeypatch):
    from backend.app.api.routes.cloud import store_token
    from backend.app.services.bambu_cloud_credentials import get_stored_token

    _set_key(monkeypatch)
    await store_token(db_session, TOKEN, "me@example.com", "global", None)

    raw = await _raw_setting(db_session, "bambu_cloud_token")
    assert raw.startswith("fernet:") and TOKEN not in raw
    assert (await get_stored_token(db_session, None))[0] == TOKEN


@pytest.mark.asyncio
@pytest.mark.integration
async def test_global_token_survives_auth_toggle_encrypted(db_session, monkeypatch):
    """global -> user -> global keeps the token readable and never plaintext."""
    from backend.app.api.routes.cloud import (
        migrate_global_cloud_token_to_user,
        migrate_user_cloud_token_to_global,
        store_token,
    )
    from backend.app.services.bambu_cloud_credentials import get_stored_token

    _set_key(monkeypatch)
    await store_token(db_session, TOKEN, "me@example.com", "global", None)
    user = await _make_user(db_session, "toggler")

    assert await migrate_global_cloud_token_to_user(db_session, user)
    await db_session.commit()
    assert (await _raw_columns(db_session, user.id))[0].startswith("fernet:")
    assert await _raw_setting(db_session, "bambu_cloud_token") is None

    assert await migrate_user_cloud_token_to_global(db_session, user)
    await db_session.commit()
    raw = await _raw_setting(db_session, "bambu_cloud_token")
    assert raw.startswith("fernet:") and TOKEN not in raw
    assert (await get_stored_token(db_session, None))[0] == TOKEN


@pytest.mark.asyncio
@pytest.mark.integration
async def test_orca_refresh_token_round_trip_user_and_global(db_session, monkeypatch):
    from backend.app.api.routes.orca_cloud import _load_credentials, _persist_rotated_tokens

    _set_key(monkeypatch)
    user = await _make_user(db_session, "orcarefresh")

    await _persist_rotated_tokens(db_session, user, ORCA_TOKEN, REFRESH, None)
    raw = await _raw_refresh(db_session, user.id)
    assert raw.startswith("fernet:") and REFRESH not in raw
    refreshed = (await db_session.execute(select(User).where(User.id == user.id))).scalar_one()
    await db_session.refresh(refreshed)
    assert (await _load_credentials(db_session, refreshed)).refresh_token == REFRESH

    await _persist_rotated_tokens(db_session, None, ORCA_TOKEN, REFRESH, None)
    for key, plain in (("orca_cloud_token", ORCA_TOKEN), ("orca_cloud_refresh_token", REFRESH)):
        stored = await _raw_setting(db_session, key)
        assert stored.startswith("fernet:") and plain not in stored
    creds = await _load_credentials(db_session, None)
    assert (creds.token, creds.refresh_token) == (ORCA_TOKEN, REFRESH)


@pytest.mark.asyncio
@pytest.mark.integration
async def test_migration_encrypts_global_and_refresh_plaintext_once(db_session, monkeypatch, caplog):
    from backend.app.core.database import _migrate_encrypt_legacy_secrets
    from backend.app.models.settings import Settings
    from backend.app.services.bambu_cloud_credentials import get_stored_token

    _patch_module_session(monkeypatch, db_session)
    _set_key(monkeypatch)
    db_session.add_all(
        [
            Settings(key="bambu_cloud_token", value=TOKEN),
            Settings(key="orca_cloud_token", value=ORCA_TOKEN),
            Settings(key="orca_cloud_refresh_token", value=REFRESH),
            Settings(key="bambu_cloud_email", value="me@example.com"),
        ]
    )
    await db_session.commit()
    user = await _make_user(db_session, "legacyrefresh", _orca_cloud_refresh_token_enc=REFRESH)

    await _migrate_encrypt_legacy_secrets()

    first = {
        k: await _raw_setting(db_session, k)
        for k in ("bambu_cloud_token", "orca_cloud_token", "orca_cloud_refresh_token")
    }
    for key, plain in (
        ("bambu_cloud_token", TOKEN),
        ("orca_cloud_token", ORCA_TOKEN),
        ("orca_cloud_refresh_token", REFRESH),
    ):
        assert first[key].startswith("fernet:") and plain not in first[key]
    assert await _raw_setting(db_session, "bambu_cloud_email") == "me@example.com"  # not a secret
    raw_refresh = await _raw_refresh(db_session, user.id)
    assert raw_refresh.startswith("fernet:") and REFRESH not in raw_refresh
    assert (await get_stored_token(db_session, None))[0] == TOKEN

    await _migrate_encrypt_legacy_secrets()  # idempotent
    for key, value in first.items():
        assert await _raw_setting(db_session, key) == value
    assert await _raw_refresh(db_session, user.id) == raw_refresh

    for secret in (TOKEN, ORCA_TOKEN, REFRESH):
        assert secret not in caplog.text


@pytest.mark.asyncio
@pytest.mark.integration
async def test_global_token_wrong_key_is_a_clear_error(db_session, monkeypatch):
    from backend.app.api.routes.cloud import store_token
    from backend.app.services.bambu_cloud_credentials import get_stored_token

    _set_key(monkeypatch)
    await store_token(db_session, TOKEN, "me@example.com", "global", None)
    raw = await _raw_setting(db_session, "bambu_cloud_token")

    _set_key(monkeypatch)  # a different key
    with pytest.raises(RuntimeError) as exc_info:
        await get_stored_token(db_session, None)
    message = str(exc_info.value)
    assert "MFA_ENCRYPTION_KEY" in message
    assert TOKEN not in message and raw not in message


@pytest.mark.asyncio
@pytest.mark.integration
async def test_global_token_not_in_api_or_logs(async_client: AsyncClient, db_session, monkeypatch, caplog):
    from backend.app.api.routes.cloud import store_token
    from backend.app.services.bambu_cloud import BambuCloudService

    _set_key(monkeypatch)
    await store_token(db_session, TOKEN, "me@example.com", "global", None)
    raw = await _raw_setting(db_session, "bambu_cloud_token")

    with (
        patch("backend.app.core.auth.is_auth_enabled", return_value=False),
        patch.object(BambuCloudService, "validate_token", AsyncMock(return_value=True)),
    ):
        for path in ("/api/v1/cloud/status", "/api/v1/settings", "/api/v1/orca-cloud/status"):
            resp = await async_client.get(path)
            assert TOKEN not in resp.text and raw not in resp.text, path
            assert "fernet:" not in resp.text, path
    assert TOKEN not in caplog.text and raw not in caplog.text
