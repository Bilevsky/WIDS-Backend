from datetime import timedelta

from app.db import SessionLocal
from app.models import User
from app.security import create_token, hash_password

BROADCAST = "FF:FF:FF:FF:FF:FF"
CORP_MAC = "AA:BB:CC:DD:EE:FF"


def event(src_mac, frame_type="Beacon", rssi=-60, ssid=None, encryption=None,
          dst_mac=BROADCAST, channel=6) -> dict:
    data = {
        "src_mac": src_mac, "dst_mac": dst_mac, "rssi": rssi,
        "frame_type": frame_type, "channel": channel,
    }
    if ssid:
        data["ssid"] = ssid
    if encryption:
        data["encryption"] = encryption
    return data


async def send_events(client, sensor, events):
    return await client.post(
        "/telemetry/batch",
        json={"events": events},
        headers={"X-API-Key": sensor["api_key"]},
    )


async def get_incidents(client, **params) -> list[dict]:
    r = await client.get("/incidents", params=params)
    assert r.status_code == 200, r.text
    return r.json()

TEST_PASSWORD = "TestPassw0rd!"


async def create_user(username: str, role: str, is_active: bool = True) -> dict:
    """Создаёт пользователя прямо в БД (минуя API)."""
    async with SessionLocal() as session:
        user = User(
            username=username,
            password_hash=hash_password(TEST_PASSWORD),
            role=role,
            is_active=is_active,
        )
        session.add(user)
        await session.commit()
        await session.refresh(user)
    return {"id": user.id, "username": username, "password": TEST_PASSWORD, "role": role}


def access_token_for(user_id: int) -> str:
    return create_token(user_id, "access", timedelta(minutes=10))[0]