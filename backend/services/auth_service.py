"""
auth_service.py — Authentication, token revocation, and user management for PacketSense IDPS.

Provides JWT-based session auth, TOTP MFA verification, password-policy
enforcement, and server-side token revocation on logout.
"""

from __future__ import annotations

import logging
import secrets
import string
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
from werkzeug.security import check_password_hash, generate_password_hash

from database.schema import UserAccount

logger = logging.getLogger("netguard.auth_service")

_ROLES = {"admin", "analyst", "hunter", "viewer"}
_JWT_ALGORITHM = "HS256"
_ACCESS_EXPIRY_HOURS = 8
_REFRESH_EXPIRY_DAYS = 30
_LEGACY_DEFAULT_SECRET = "netguard-change-in-production"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AuthService:
    """JWT + TOTP authentication and user management."""

    def __init__(self, settings_repo, audit_service) -> None:
        self._settings_repo = settings_repo
        self._audit = audit_service
        self._secret_cache: str | None = None
        self._secret_lock = threading.Lock()
        self._revoked_jtis: dict[str, float] = {}
        self._revoked_lock = threading.Lock()

    def _secret(self) -> str:
        """Return persisted random JWT signing secret, rotating any legacy default."""
        if self._secret_cache is not None:
            return self._secret_cache

        with self._secret_lock:
            if self._secret_cache is not None:
                return self._secret_cache

            stored = None
            if self._settings_repo is not None:
                try:
                    stored = self._settings_repo.get("jwt_secret")
                except Exception:
                    stored = None

            if stored and stored != _LEGACY_DEFAULT_SECRET:
                self._secret_cache = stored
                return stored

            new_secret = secrets.token_urlsafe(48)
            persisted = False
            if self._settings_repo is not None:
                try:
                    persisted = bool(self._settings_repo.set("jwt_secret", new_secret))
                except Exception:
                    persisted = False

            if persisted:
                logger.info("Generated and persisted a new JWT signing secret.")
            else:
                logger.error("Could not persist JWT signing secret; using ephemeral in-process secret.")
            self._secret_cache = new_secret
            return new_secret

    def _session_factory(self):
        from backend.api import dependencies
        factory = dependencies.get("session_factory")
        if factory is None:
            raise RuntimeError("session_factory not registered in DI registry")
        return factory

    def login(self, username: str, password: str, totp_code: str | None = None) -> dict:
        """Authenticate a user and return access/refresh JWT tokens."""
        with self._session_factory()() as session:
            user = session.query(UserAccount).filter_by(username=username, active=1).first()
            if not user or not check_password_hash(user.password_hash, password):
                if self._audit:
                    self._audit.log("anonymous", "LOGIN_FAILED", "/api/v1/auth/login", {"username": username})
                raise ValueError("LOGIN_FAILED")

            if user.mfa_enabled:
                if not totp_code:
                    raise ValueError("MFA_REQUIRED")
                totp = pyotp.TOTP(user.mfa_secret)
                if not totp.verify(totp_code, valid_window=1):
                    if self._audit:
                        self._audit.log(username, "MFA_INVALID", "/api/v1/auth/login", {})
                    raise ValueError("MFA_INVALID")

            user.last_login = _utc_now()
            role = user.role
            session.commit()

        if self._audit:
            self._audit.log(username, "LOGIN", "/api/v1/auth/login", {})
        return {
            "access_token": self._make_access_token(username, role),
            "refresh_token": self._make_refresh_token(username),
            "username": username,
            "role": role,
        }

    def refresh(self, refresh_token: str) -> dict:
        """Issue a new access token given a valid, non-revoked refresh token."""
        payload = self.validate_token(refresh_token)
        if payload.get("type") != "refresh":
            raise ValueError("INVALID_TOKEN")
        username = payload["sub"]
        with self._session_factory()() as session:
            user = session.query(UserAccount).filter_by(username=username, active=1).first()
            if not user:
                raise ValueError("USER_NOT_FOUND")
            role = user.role
        return {"access_token": self._make_access_token(username, role), "username": username, "role": role}

    def revoke_token(self, token: str) -> None:
        """Revoke a JWT by its JTI until its natural expiry."""
        try:
            payload = jwt.decode(token, self._secret(), algorithms=[_JWT_ALGORITHM])
        except Exception:
            return
        jti = payload.get("jti")
        exp = float(payload.get("exp", time.time() + 3600))
        if not jti:
            return
        now = time.time()
        with self._revoked_lock:
            self._revoked_jtis = {k: v for k, v in self._revoked_jtis.items() if v > now}
            self._revoked_jtis[jti] = exp

    def create_user(self, username: str, password: str, role: str) -> dict:
        """Create a new user account enforcing password policy."""
        if role not in _ROLES:
            raise ValueError(f"Invalid role. Must be one of: {', '.join(sorted(_ROLES))}")
        issues = _password_policy_issues(password)
        if issues:
            raise ValueError("Password policy not met: " + "; ".join(issues))

        now = _utc_now()
        with self._session_factory()() as session:
            if session.query(UserAccount).filter_by(username=username).first():
                raise ValueError("USERNAME_TAKEN")
            user = UserAccount(
                username=username,
                password_hash=generate_password_hash(password),
                role=role,
                created_at=now,
                active=1,
            )
            session.add(user)
            session.commit()
            uid = user.id

        if self._audit:
            self._audit.log("system", "USER_CREATED", "/api/v1/auth/users", {"username": username, "role": role})
        return {"id": uid, "username": username, "role": role, "created_at": now}

    def validate_token(self, token: str) -> dict:
        """Decode and validate a JWT; raises ValueError if expired, revoked, or invalid."""
        try:
            payload = jwt.decode(token, self._secret(), algorithms=[_JWT_ALGORITHM])
        except jwt.ExpiredSignatureError:
            raise ValueError("TOKEN_EXPIRED")
        except jwt.InvalidTokenError as exc:
            raise ValueError(f"INVALID_TOKEN: {exc}")

        jti = payload.get("jti")
        if jti:
            with self._revoked_lock:
                if jti in self._revoked_jtis:
                    raise ValueError("TOKEN_REVOKED")
        return payload

    verify_token = validate_token

    def _make_access_token(self, username: str, role: str) -> str:
        exp = datetime.now(timezone.utc) + timedelta(hours=_ACCESS_EXPIRY_HOURS)
        return jwt.encode(
            {
                "sub": username,
                "role": role,
                "type": "access",
                "jti": str(uuid.uuid4()),
                "exp": exp,
            },
            self._secret(),
            algorithm=_JWT_ALGORITHM,
        )

    def _make_refresh_token(self, username: str) -> str:
        exp = datetime.now(timezone.utc) + timedelta(days=_REFRESH_EXPIRY_DAYS)
        return jwt.encode(
            {
                "sub": username,
                "type": "refresh",
                "jti": str(uuid.uuid4()),
                "exp": exp,
            },
            self._secret(),
            algorithm=_JWT_ALGORITHM,
        )


def _password_policy_issues(password: str) -> list[str]:
    """Return list of unmet password policy criteria (empty = valid)."""
    issues = []
    if len(password) < 12:
        issues.append("at least 12 characters")
    if not any(c.isupper() for c in password):
        issues.append("at least one uppercase letter")
    if not any(c.isdigit() for c in password):
        issues.append("at least one digit")
    if not any(c in string.punctuation for c in password):
        issues.append("at least one special character")
    return issues


def password_policy_valid(password: str) -> bool:
    return len(_password_policy_issues(password)) == 0
