import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt

from app.config import settings


# API-ключи сенсоров
def generate_api_key() -> str:
    """Случайный ключ, который увидит только владелец сенсора."""
    return secrets.token_urlsafe(32)


def hash_api_key(api_key: str) -> str:
    """SHA-256 хеш: 64 символа, именно столько у нас в столбце api_key_hash."""
    return hashlib.sha256(api_key.encode()).hexdigest()


# Пароли пользователей
def hash_password(password: str) -> str:
    """PBKDF2-SHA256 со случайной солью. Формат: алгоритм$итерации$соль$хеш."""
    salt = secrets.token_bytes(16)
    iterations = settings.password_iterations
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iterations, salt_hex, hash_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        )
    except ValueError:
        return False
    return hmac.compare_digest(digest.hex(), hash_hex)  # сравнение без утечки по времени


# ---------- JWT ----------
def create_token(user_id: int, token_type: str, lifetime: timedelta) -> tuple[str, str]:
    """Возвращает (токен, jti). jti это уникальный номер токена, нужен для отзыва."""
    jti = uuid.uuid4().hex
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "type": token_type,  # "access" или "refresh"
        "jti": jti,
        "iat": now,
        "exp": now + lifetime,
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, jti


def decode_token(token: str, expected_type: str) -> dict:
    """Проверяет подпись, срок жизни и тип токена. При проблеме бросает jwt.PyJWTError."""
    payload = jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],  # задаём алгоритм
        options={"require": ["exp", "sub", "jti", "type"]},
    )
    if payload["type"] != expected_type:
        raise jwt.InvalidTokenError("Неверный тип токена")
    return payload