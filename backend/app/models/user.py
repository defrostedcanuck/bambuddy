from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.core.database import Base
from backend.app.core.encryption import decrypt_optional, encrypt_optional
from backend.app.utils.local_time import utcnow_naive

if TYPE_CHECKING:
    from backend.app.models.group import Group
    from backend.app.models.user_email_pref import UserEmailPreference

# The system group whose members are admins.
ADMIN_GROUP_NAME = "Administrators"


class User(Base):
    """User model for authentication and authorization.

    Users can belong to multiple groups, and their permissions are additive
    across all groups. The legacy 'role' field is kept for backward compatibility
    but is_admin property now also considers group membership.
    """

    __tablename__ = "users"
    # SQLite would give a freed id to the next row; see core/database AUTOINCREMENT_TABLES
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    email: Mapped[str | None] = mapped_column(String(255), unique=True, index=True, nullable=True)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(
        String(20), default="user"
    )  # "admin" or "user" (legacy, kept for backward compat)
    auth_source: Mapped[str] = mapped_column(String(20), default="local")  # "local", "ldap", or "oidc"
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())

    # Set whenever the local password is changed/reset — used to invalidate JWTs
    # issued before the change (M-R7-B).  NULL means no password change recorded yet.
    # Set at creation too, whichever way the user is created: sessions name the
    # user by username, and a deleted user's still-valid JWTs must not sign in
    # whoever is given the name next.
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, default=utcnow_naive)

    # Personal access code for a virtual printer (#1430): entered in the user's
    # slicer instead of the virtual printer's own code, it tells the virtual
    # printer whose upload it is. Kept readable (as printers' and virtual
    # printers' codes are), since the user has to read it back to type it in.
    # NULL until the user first opens it. A credential: never logged, never in
    # an API response other than the user's own.
    slicer_access_code: Mapped[str | None] = mapped_column(String(8), nullable=True, unique=True, index=True)

    # Per-user Bambu Cloud credentials (when auth is enabled, each user has their own).
    # The token is encrypted at rest like the TOTP and OIDC secrets
    # (``core.encryption``, ``fernet:`` prefix). Use ``.cloud_token`` (decrypts on
    # read, encrypts on write); in Core UPDATEs write ``_cloud_token_enc`` with
    # ``encrypt_optional``. TEXT because the ciphertext is ~4/3 the token's length.
    _cloud_token_enc: Mapped[str | None] = mapped_column("cloud_token", Text, nullable=True, default=None)

    @property
    def cloud_token(self) -> str | None:
        return decrypt_optional(self._cloud_token_enc)

    @cloud_token.setter
    def cloud_token(self, value: str | None) -> None:
        self._cloud_token_enc = encrypt_optional(value)

    cloud_email: Mapped[str | None] = mapped_column(String(255), nullable=True, default=None)
    # "global" or "china"; NULL treated as "global" for legacy rows.
    cloud_region: Mapped[str | None] = mapped_column(String(10), nullable=True, default=None)
    # Set when Bambu answers 401 to a call made with ``cloud_token`` — the token
    # has expired or been revoked. NULL means "not known to be dead". The token
    # itself is kept: clearing it would lose the email/region we show on the
    # re-login form, and a token can only be replaced by signing in again anyway.
    # Bambu's token is opaque and carries no expiry we can read, and Bambuddy
    # does not persist the refresh token, so this flag is the *only* record that
    # a stored credential has stopped working (#2562 follow-up).
    cloud_token_invalid_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, default=None)
    # When Bambu says ``cloud_token`` expires (UTC, naive), from ``expiresIn`` in
    # the login response (about 90 days). NULL when unknown, e.g. a pasted token.
    cloud_token_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, default=None)

    # Per-user Orca Cloud credentials. Unlike Bambu Cloud, Orca uses Supabase PKCE
    # with short-lived access tokens (1h) and rotating single-use refresh tokens,
    # so we store the refresh token + expiry alongside the access token.
    # Encrypted at rest exactly like ``cloud_token`` above.
    _orca_cloud_token_enc: Mapped[str | None] = mapped_column("orca_cloud_token", Text, nullable=True, default=None)

    @property
    def orca_cloud_token(self) -> str | None:
        return decrypt_optional(self._orca_cloud_token_enc)

    @orca_cloud_token.setter
    def orca_cloud_token(self, value: str | None) -> None:
        self._orca_cloud_token_enc = encrypt_optional(value)

    # The refresh token is a credential too (it mints new access tokens), so it
    # is encrypted the same way. TEXT: ciphertext outgrows the old VARCHAR(128).
    _orca_cloud_refresh_token_enc: Mapped[str | None] = mapped_column(
        "orca_cloud_refresh_token", Text, nullable=True, default=None
    )

    @property
    def orca_cloud_refresh_token(self) -> str | None:
        return decrypt_optional(self._orca_cloud_refresh_token_enc)

    @orca_cloud_refresh_token.setter
    def orca_cloud_refresh_token(self, value: str | None) -> None:
        self._orca_cloud_refresh_token_enc = encrypt_optional(value)

    orca_cloud_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, default=None)
    orca_cloud_email: Mapped[str | None] = mapped_column(String(255), nullable=True, default=None)
    orca_cloud_user_id: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    # Transient PKCE state held between /orca-cloud/auth/start and /orca-cloud/auth/finish.
    # Cleared on successful finish; expires after 10 minutes if the user abandons the flow.
    orca_cloud_pending_verifier: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    orca_cloud_pending_state: Mapped[str | None] = mapped_column(String(32), nullable=True, default=None)
    orca_cloud_pending_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, default=None)

    # Per-user 3D Filament Profiles connection (#2981). The device flow issues
    # one token with no expiry and no refresh token, so this is all there is:
    # the token, the account's email for the settings card, and the device-code
    # state held between /threedfp/device/start and /threedfp/device/poll.
    threedfp_token: Mapped[str | None] = mapped_column(String(255), nullable=True, default=None)
    threedfp_email: Mapped[str | None] = mapped_column(String(255), nullable=True, default=None)
    threedfp_pending_device_code: Mapped[str | None] = mapped_column(String(255), nullable=True, default=None)
    threedfp_pending_interval: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    threedfp_pending_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, default=None)

    # Relationship to groups through association table
    groups: Mapped[list[Group]] = relationship(
        "Group",
        secondary="user_groups",
        back_populates="users",
        lazy="selectin",
    )

    # Relationship to email notification preferences
    email_preferences: Mapped[UserEmailPreference | None] = relationship(
        "UserEmailPreference",
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan",
        lazy="select",
    )

    @property
    def is_admin(self) -> bool:
        """Check if user is an admin.

        Returns True if:
        - User has legacy role='admin', OR
        - User belongs to the Administrators group
        """
        if self.role == "admin":
            return True
        return any(g.name == ADMIN_GROUP_NAME for g in self.groups)

    def sync_role_to_groups(self) -> None:
        """Make the legacy ``role`` say what the groups say.

        ``is_admin`` honours either, so a user moved out of Administrators
        whose role still read "admin" stayed an admin, with nothing in the UI
        to change it (#3533). Call after every change to ``groups``; needs
        them loaded.
        """
        self.role = "admin" if any(g.name == ADMIN_GROUP_NAME for g in self.groups) else "user"

    def get_permissions(self) -> set[str]:
        """Get all permissions from all groups the user belongs to.

        Returns a set of permission strings. Permissions are additive across groups.
        """
        permissions: set[str] = set()
        for group in self.groups:
            if group.permissions:
                permissions.update(group.permissions)
        return permissions

    def has_permission(self, permission: str) -> bool:
        """Check if user has a specific permission.

        Admins have all permissions. For other users, checks if the permission
        exists in any of their groups.
        """
        if self.is_admin:
            return True
        return permission in self.get_permissions()

    def has_all_permissions(self, *permissions: str) -> bool:
        """Check if user has ALL specified permissions.

        Admins have all permissions. For other users, checks if all permissions
        exist in their combined group permissions.
        """
        if self.is_admin:
            return True
        user_permissions = self.get_permissions()
        return all(p in user_permissions for p in permissions)

    def has_any_permission(self, *permissions: str) -> bool:
        """Check if user has ANY of the specified permissions.

        Admins have all permissions. For other users, checks if at least one
        permission exists in their combined group permissions.
        """
        if self.is_admin:
            return True
        user_permissions = self.get_permissions()
        return any(p in user_permissions for p in permissions)

    def __repr__(self) -> str:
        return f"<User {self.username}>"
