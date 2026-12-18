from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from cryptography.fernet import Fernet, InvalidToken

PBKDF2_ITERATIONS = 310_000
PBKDF2_MIN_ITERATIONS = 1_000
PBKDF2_MAX_ITERATIONS = 10_000_000
ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt, expected = stored.split("$", 3)
    except ValueError:
        return False
    if scheme != "pbkdf2_sha256":
        return False
    try:
        rounds = int(iterations)
    except (TypeError, ValueError):
        return False
    if rounds < PBKDF2_MIN_ITERATIONS or rounds > PBKDF2_MAX_ITERATIONS:
        return False
    try:
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("utf-8"), rounds
        )
    except (ValueError, OverflowError):
        return False
    return hmac.compare_digest(digest.hex(), expected)


def password_version(password_hash: str) -> str:
    """Short fingerprint of the password hash; changing a password revokes tokens."""
    return hashlib.sha256(password_hash.encode("utf-8")).hexdigest()[:24]


def create_access_token(
    user_id: int, username: str, role: str, password_hash: str, settings: Any
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "pv": password_version(password_hash),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)


def decode_access_token(token: str, settings: Any) -> dict[str, Any]:
    return jwt.decode(token, settings.secret_key, algorithms=[ALGORITHM])


class SecretBox:
    """Symmetric encryption for secrets at rest (node API keys, channel configs, backups)."""

    def __init__(self, fernet_key: str | None, secret_key: str) -> None:
        if fernet_key:
            key = fernet_key.encode("utf-8")
        else:
            # Derive a stable Fernet key from SECRET_KEY when FERNET_KEY is not provided.
            key = base64.urlsafe_b64encode(hashlib.sha256(secret_key.encode("utf-8")).digest())
        self._fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError(
                "Не удалось расшифровать секрет. Проверьте FERNET_KEY / SECRET_KEY."
            ) from exc
