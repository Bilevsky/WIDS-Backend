import asyncio

import jwt
from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import get_current_user, issue_tokens
from app.deps import get_session
from app.models import User
from app.redis_client import redis
from app.schemas import RefreshRequest, TokenPair, UserRead
from app.security import decode_token, hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

MAX_LOGIN_FAILS = 5        # неверных паролей подряд
LOCK_SECONDS = 15 * 60     # на сколько блокируем вход

# Для несуществующего логина всё равно проверяем пароль
DUMMY_HASH = hash_password("dummy-password")


@router.post("/login", response_model=TokenPair)
async def login(
    form: OAuth2PasswordRequestForm = Depends(),
    session: AsyncSession = Depends(get_session),
):
    fail_key = f"loginfail:{form.username}"
    fails = await redis.get(fail_key)
    if fails and int(fails) >= MAX_LOGIN_FAILS:
        raise HTTPException(
            status_code=429,
            detail="Слишком много неудачных попыток входа, попробуйте через 15 минут",
            headers={"Retry-After": str(LOCK_SECONDS)},
        )

    result = await session.execute(select(User).where(User.username == form.username))
    user = result.scalars().first()
    stored_hash = user.password_hash if user else DUMMY_HASH
    password_ok = await asyncio.to_thread(verify_password, form.password, stored_hash)

    if user is None or not password_ok or not user.is_active:
        count = await redis.incr(fail_key)
        if count == 1:
            await redis.expire(fail_key, LOCK_SECONDS)
        # Ответ одинаковый для всех причин
        raise HTTPException(status_code=401, detail="Неверное имя пользователя или пароль")

    await redis.delete(fail_key)
    return await issue_tokens(user)


@router.post("/refresh", response_model=TokenPair)
async def refresh(data: RefreshRequest, session: AsyncSession = Depends(get_session)):
    """Меняет refresh-токен на новую пару. Старый refresh становится недействительным."""
    invalid = HTTPException(status_code=401, detail="Недействительный refresh-токен")
    try:
        payload = decode_token(data.refresh_token, "refresh")
    except jwt.PyJWTError:
        raise invalid
    # delete возвращает, сколько ключей удалено: 0 значит, токен уже использован или отозван
    if not await redis.delete(f"refresh:{payload['jti']}"):
        raise invalid
    user = await session.get(User, int(payload["sub"]))
    if user is None or not user.is_active:
        raise invalid
    return await issue_tokens(user)


@router.post("/logout", status_code=204)
async def logout(data: RefreshRequest):
    """Отзывает refresh-токен."""
    try:
        payload = decode_token(data.refresh_token, "refresh")
    except jwt.PyJWTError:
        return
    await redis.delete(f"refresh:{payload['jti']}")


@router.get("/me", response_model=UserRead)
async def me(user: User = Depends(get_current_user)):
    return user