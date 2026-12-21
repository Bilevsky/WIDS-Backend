
from app import alerts
from app.config import settings
from app.redis_client import redis
from tests.helpers import event, get_incidents, send_events

ATTACKER = "DE:AD:BE:EF:00:01"
TWIN = event(ATTACKER, ssid="CorpWiFi", encryption="WPA2")


async def attack(client, sensor, events=None):
    r = await send_events(client, sensor, events or [TWIN])
    assert r.status_code == 201


async def feed(client, after_id=0) -> dict:
    r = await client.get("/alerts", params={"after_id": after_id})
    assert r.status_code == 200, r.text
    return r.json()


async def resolve_all(client):
    for incident in await get_incidents(client):
        await client.patch(f"/incidents/{incident['id']}/status", json={"status": "RESOLVED"})


async def test_critical_incident_creates_alert(client, sensors, whitelist):
    await attack(client, sensors[0])
    data = await feed(client)
    assert len(data["alerts"]) == 1
    alert = data["alerts"][0]
    assert alert["type"] == "EVIL_TWIN"
    assert alert["source_mac"] == ATTACKER
    assert "Evil Twin" in alert["title"]
    assert ATTACKER in alert["message"]


async def test_repeat_within_cooldown_is_suppressed(client, sensors, whitelist):
    await attack(client, sensors[0])
    # Аналитик закрыл инцидент, атака продолжается: инцидент новый, а оповещения нет
    await resolve_all(client)
    await attack(client, sensors[0])
    assert len(await get_incidents(client)) == 2
    assert len((await feed(client))["alerts"]) == 1


async def test_alert_again_after_cooldown_expired(client, sensors, whitelist):
    await attack(client, sensors[0])
    await resolve_all(client)
    await redis.delete(f"alert:EVIL_TWIN:{ATTACKER}")  # имитирует истёкшие 5 минут
    await attack(client, sensors[0])
    ids = [a["id"] for a in (await feed(client))["alerts"]]
    assert ids == [1, 2]


async def test_cooldown_is_per_attack_and_per_source(client, sensors, whitelist):
    await attack(client, sensors[0])
    other = event("DE:AD:BE:EF:00:09", ssid="CorpWiFi", encryption="WPA2")
    await attack(client, sensors[0], [other])
    assert len((await feed(client))["alerts"]) == 2


async def test_cooldown_key_has_expiry(client, sensors, whitelist):
    await attack(client, sensors[0])
    ttl = await redis.ttl(f"alert:EVIL_TWIN:{ATTACKER}")
    assert 0 < ttl <= settings.alert_cooldown_seconds


async def test_non_critical_incident_has_no_alert_by_default(client, sensors, whitelist):
    rogue = event("66:66:66:66:66:66", "Probe Request", rssi=-35)  # MEDIUM
    await attack(client, sensors[0], [rogue])
    assert len(await get_incidents(client)) == 1
    assert (await feed(client))["alerts"] == []


async def test_min_severity_is_configurable(client, sensors, whitelist, monkeypatch):
    monkeypatch.setattr(settings, "alert_min_severity", "MEDIUM")
    rogue = event("66:66:66:66:66:66", "Probe Request", rssi=-35)
    await attack(client, sensors[0], [rogue])
    assert len((await feed(client))["alerts"]) == 1


async def test_after_id_returns_only_newer_alerts(client, sensors, whitelist):
    await attack(client, sensors[0])
    other = event("DE:AD:BE:EF:00:09", ssid="CorpWiFi", encryption="WPA2")
    await attack(client, sensors[0], [other])

    data = await feed(client, after_id=1)
    assert [a["id"] for a in data["alerts"]] == [2]
    assert data["last_id"] == 2
    assert (await feed(client, after_id=2))["alerts"] == []


async def test_without_after_id_only_last_id_is_returned(client, sensors, whitelist):
    await attack(client, sensors[0])
    r = await client.get("/alerts")
    assert r.status_code == 200
    assert r.json() == {"last_id": 1, "alerts": []}


async def test_feed_is_trimmed(client, sensors, whitelist, monkeypatch):
    monkeypatch.setattr(settings, "alert_feed_size", 2)
    for i in range(1, 5):
        incident = {
            "id": i, "type": "EVIL_TWIN", "severity": "CRITICAL",
            "source_mac": f"DE:AD:BE:EF:00:0{i}", "x": None, "y": None, "details": None,
        }
        await alerts.publish_alert(incident)
    ids = [a["id"] for a in (await feed(client))["alerts"]]
    assert ids == [3, 4]


async def test_alerts_require_login(make_client):
    anon = await make_client()
    assert (await anon.get("/alerts")).status_code == 401
    viewer = await make_client("Viewer")
    assert (await viewer.get("/alerts")).status_code == 200


async def test_failed_publish_does_not_break_telemetry(client, sensors, whitelist, monkeypatch):
    async def failing_publish(incident):
        raise RuntimeError("сбой")

    monkeypatch.setattr(alerts, "publish_alert", failing_publish)
    r = await send_events(client, sensors[0], [TWIN])
    assert r.status_code == 201                      # сенсору отвечает успешно
    assert len(await get_incidents(client)) == 1     # инцидент создан
    assert await redis.exists(f"alert:EVIL_TWIN:{ATTACKER}") == 0  # антиспам не заблокировал повтор