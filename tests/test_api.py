from sqlalchemy import select

from app.config import settings
from app.db import SessionLocal
from app.models import Sensor, TelemetryEvent
from app.security import hash_api_key
from tests.helpers import event, get_incidents, send_events

ROGUE = event("66:66:66:66:66:66", "Probe Request", rssi=-35)
TWIN = event("DE:AD:BE:EF:00:01", ssid="CorpWiFi", encryption="WPA2")
OK_EVENT = event("11:22:33:44:55:66", "Probe Request", rssi=-60)


# Инциденты
async def test_incident_filters(client, sensors, whitelist):
    await send_events(client, sensors[0], [TWIN, ROGUE])
    assert len(await get_incidents(client)) == 2
    assert len(await get_incidents(client, type="ROGUE_DEVICE")) == 1
    assert len(await get_incidents(client, severity="CRITICAL")) == 1
    assert len(await get_incidents(client, source_mac="de:ad:be:ef:00:01")) == 1
    assert await get_incidents(client, status="RESOLVED") == []


async def test_invalid_filter_value_is_rejected(client):
    r = await client.get("/incidents", params={"type": "BAD"})
    assert r.status_code == 422


async def test_status_change(client, sensors, whitelist):
    await send_events(client, sensors[0], [ROGUE])
    incident_id = (await get_incidents(client))[0]["id"]

    r = await client.patch(f"/incidents/{incident_id}/status", json={"status": "IN_PROGRESS"})
    assert r.status_code == 200
    assert r.json()["status"] == "IN_PROGRESS"

    r = await client.patch(f"/incidents/{incident_id}/status", json={"status": "DONE"})
    assert r.status_code == 422

    r = await client.patch("/incidents/9999/status", json={"status": "RESOLVED"})
    assert r.status_code == 404


async def test_comments(client, sensors, whitelist):
    await send_events(client, sensors[0], [ROGUE])
    incident_id = (await get_incidents(client))[0]["id"]

    r = await client.post(
        f"/incidents/{incident_id}/comments", json={"text": "Проверил"}
    )
    assert r.status_code == 201
    assert r.json()["author"] == "admin"
    r = await client.get(f"/incidents/{incident_id}/comments")
    assert [c["text"] for c in r.json()] == ["Проверил"]

    r = await client.post("/incidents/9999/comments", json={"text": "x"})
    assert r.status_code == 404


# Телеметрия и ключи
async def test_batch_is_stored_with_sensor_from_key(client, sensors, whitelist):
    r = await send_events(client, sensors[1], [OK_EVENT, event("aa:bb:cc:dd:ee:01", rssi=-70)])
    assert r.status_code == 201
    assert r.json() == {"accepted": 2}

    async with SessionLocal() as session:
        rows = (await session.execute(select(TelemetryEvent))).scalars().all()
    assert len(rows) == 2
    assert {row.sensor_id for row in rows} == {sensors[1]["id"]}
    assert "AA:BB:CC:DD:EE:01" in {row.src_mac for row in rows}  # MAC приведен к верхнему регистру


async def test_missing_key_is_rejected(client):
    r = await client.post("/telemetry/batch", json={"events": [OK_EVENT]})
    assert r.status_code in (401, 403)


async def test_wrong_key_is_rejected(client, sensors):
    r = await client.post(
        "/telemetry/batch", json={"events": [OK_EVENT]}, headers={"X-API-Key": "wrong"}
    )
    assert r.status_code == 401


async def test_invalid_data_is_rejected(client, sensors):
    for bad in (event("11:22:33:44:55:66", rssi=50), event("11:22:33:44:55:66", frame_type="Hello")):
        r = await send_events(client, sensors[0], [bad])
        assert r.status_code == 422


async def test_disabled_sensor_is_rejected(client, sensors):
    r = await client.patch(f"/sensors/{sensors[0]['id']}", json={"is_active": False})
    assert r.status_code == 200
    r = await send_events(client, sensors[0], [OK_EVENT])
    assert r.status_code == 401


async def test_rate_limit(client, sensors, monkeypatch):
    monkeypatch.setattr(settings, "rate_limit_per_minute", 3)
    codes = [(await send_events(client, sensors[0], [OK_EVENT])).status_code for _ in range(4)]
    assert codes == [201, 201, 201, 429]
    # Лимит считается отдельно для каждого сенсора
    assert (await send_events(client, sensors[1], [OK_EVENT])).status_code == 201


async def test_api_key_is_stored_only_as_hash(client):
    r = await client.post("/sensors", json={"name": "s", "x": 0, "y": 0})
    data = r.json()
    assert "api_key_hash" not in data
    async with SessionLocal() as session:
        sensor = await session.get(Sensor, data["id"])
    assert sensor.api_key_hash == hash_api_key(data["api_key"])
    assert sensor.api_key_hash != data["api_key"]


async def test_rotate_key_invalidates_old_key(client, sensors):
    old = sensors[0]
    r = await client.post(f"/sensors/{old['id']}/rotate-key")
    new_key = r.json()["api_key"]
    assert (await send_events(client, old, [OK_EVENT])).status_code == 401
    assert (await send_events(client, {"api_key": new_key}, [OK_EVENT])).status_code == 201