import asyncio
import logging
from datetime import timedelta

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db import SessionLocal
from app.deps import get_session
from app.models import User
from app.redis_client import redis
from app.schemas import TokenPair
from app.security import create_token, decode_token, hash_password

logger = logging.getLogger("wids.auth")

# Эта схема нужна, чтобы в Swagger работала кнопка Authorize с логином и паролем
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

ROLE_LEVEL = {"Viewer": 1, "Analyst": 2, "Admin": 3}


async def issue_tokens(user: User) -> TokenPair:
    """Выдаёт пару токенов. Refresh запоминаем в Redis: пока записи нет, токен недействителен."""
    access, _ = create_token(user.id, "access", timedelta(minutes=settings.access_token_minutes))
    refresh, jti = create_token(user.id, "refresh", timedelta(days=settings.refresh_token_days))
    await redis.set(f"refresh:{jti}", str(user.id), ex=settings.refresh_token_days * 86400)
    return TokenPair(access_token=access, refresh_token=refresh)


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    session: AsyncSession = Depends(get_session),
) -> User:
    """Определяет пользователя по access-токену."""
    unauthorized = HTTPException(
        status_code=401,
        detail="Недействительный или просроченный токен",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_token(token, "access")
    except jwt.PyJWTError:
        raise unauthorized
    user = await session.get(User, int(payload["sub"]))  # роль берём из БД, а не из токена
    if user is None or not user.is_active:
        raise unauthorized
    return user


def require_role(minimum: str):
    """Пускает пользователей с ролью не ниже указанной (Admin выше Analyst выше Viewer)."""

    async def checker(user: User = Depends(get_current_user)) -> User:
        if ROLE_LEVEL.get(user.role, 0) < ROLE_LEVEL[minimum]:
            raise HTTPException(status_code=403, detail="Недостаточно прав")
        return user

    return checker


# Готовые зависимости для роутеров
require_viewer = require_role("Viewer")
require_analyst = require_role("Analyst")
require_admin = require_role("Admin")


async def ensure_first_admin() -> None:
    """Если пользователей нет, создаёт администратора из ADMIN_USERNAME / ADMIN_PASSWORD."""
    if not settings.admin_password:
        return
    if len(settings.admin_password) < 8:
        logger.error("ADMIN_PASSWORD короче 8 символов, администратор не создан")
        return
    try:
        async with SessionLocal() as session:
            if await session.scalar(select(func.count()).select_from(User)):
                return
            password_hash = await asyncio.to_thread(hash_password, settings.admin_password)
            session.add(User(username=settings.admin_username, password_hash=password_hash, role="Admin"))
            await session.commit()
        logger.warning("Создан первый администратор «%s»", settings.admin_username)
    except Exception:
        logger.exception("Не удалось создать администратора (применены ли миграции?)")