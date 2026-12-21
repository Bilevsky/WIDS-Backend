import os
from urllib.parse import urlparse

from sqlalchemy.engine import make_url

TEST_DB_NAME = "wids_test"

# Подменяем настройки ДО импорта приложения: тесты идут в отдельную БД и Redis db 1
_original = make_url(os.environ["DATABASE_URL"])
ADMIN_DSN = _original.set(drivername="postgresql").render_as_string(hide_password=False)
os.environ["DATABASE_URL"] = _original.set(database=TEST_DB_NAME).render_as_string(
    hide_password=False
)
os.environ["REDIS_URL"] = urlparse(os.environ["REDIS_URL"])._replace(path="/1").geturl()

# Безопасные значения для тестов: свой секрет, быстрые пароли
os.environ["JWT_SECRET"] = "test-secret-for-pytest-only-" + "x" * 32
os.environ["PASSWORD_ITERATIONS"] = "1000"
os.environ["ADMIN_PASSWORD"] = ""
os.environ["ALERT_MIN_SEVERITY"] = "CRITICAL"

import asyncpg
import httpx
import pytest_asyncio
from sqlalchemy import text

from app import models  # noqa: F401  (регистрирует таблицы)
from app.config import settings
from app.db import Base, engine
from app.main import app
from app.redis_client import redis
from tests.helpers import access_token_for, create_user

SENSOR_POSITIONS = [("sensor-1", 0, 0), ("sensor-2", 10, 0), ("sensor-3", 5, 8)]


@pytest_asyncio.fixture(scope="session", loop_scope="session", autouse=True)
async def prepare_database():
    # Защита: тесты не должны трогать рабочие данные
    assert settings.database_url.endswith(f"/{TEST_DB_NAME}")
    assert settings.redis_url.endswith("/1")

    conn = await asyncpg.connect(ADMIN_DSN)
    try:
        exists = await conn.fetchval(
            "SELECT 1 FROM pg_database WHERE datname = $1", TEST_DB_NAME
        )
        if not exists:
            await conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')
    finally:
        await conn.close()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield
    await engine.dispose()
    await redis.aclose()


@pytest_asyncio.fixture(autouse=True)
async def clean_state(prepare_database):
    """Перед каждым тестом: пустые таблицы и пустой тестовый Redis."""
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    async with engine.begin() as conn:
        await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    await redis.flushdb()
    yield


@pytest_asyncio.fixture
async def make_client():
    """Фабрика клиентов. make_client() без роли это аноним, make_client("Analyst") входит под ролью."""
    opened = []

    async def factory(role: str | None = None, username: str | None = None):
        headers = {}
        if role:
            user = await create_user(username or f"{role.lower()}-user", role)
            headers = {"Authorization": f"Bearer {access_token_for(user['id'])}"}
        transport = httpx.ASGITransport(app=app)
        c = httpx.AsyncClient(transport=transport, base_url="http://test", headers=headers)
        opened.append(c)
        return c

    yield factory
    for c in opened:
        await c.aclose()


@pytest_asyncio.fixture
async def client(make_client):
    """Клиент под администратором: так продолжают работать тесты прошлых недель."""
    return await make_client("Admin", "admin")


@pytest_asyncio.fixture
async def sensors(client):
    """Три сенсора, как в эмуляторе. В словарях есть id, x, y и api_key."""
    result = []
    for name, x, y in SENSOR_POSITIONS:
        r = await client.post("/sensors", json={"name": name, "x": x, "y": y})
        assert r.status_code == 201, r.text
        result.append(r.json())
    return result


@pytest_asyncio.fixture
async def whitelist(client):
    """Корпоративная точка доступа и одно корпоративное устройство."""
    r = await client.post(
        "/whitelist/aps",
        json={"ssid": "CorpWiFi", "mac": "AA:BB:CC:DD:EE:FF", "encryption": "WPA2"},
    )
    assert r.status_code == 201, r.text
    r = await client.post(
        "/whitelist/devices", json={"mac": "11:22:33:44:55:66", "description": "тест"}
    )
    assert r.status_code == 201, r.text