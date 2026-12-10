import pytest

from tests.helpers import CORP_MAC, event, get_incidents, send_events

ATTACKER = "DE:AD:BE:EF:00:01"
DEAUTHER = "DE:AD:BE:EF:00:02"


async def test_normal_traffic_makes_no_incidents(client, sensors, whitelist):
    events = [
        event(CORP_MAC, "Beacon", rssi=-50, ssid="CorpWiFi", encryption="WPA2"),
        event("11:22:33:44:55:66", "Probe Request", rssi=-40),
    ]
    r = await send_events(client, sensors[0], events)
    assert r.status_code == 201
    assert await get_incidents(client) == []


# Evil Twin 
async def test_evil_twin_unknown_mac(client, sensors, whitelist):
    await send_events(client, sensors[0], [event(ATTACKER, ssid="CorpWiFi", encryption="WPA2")])
    incidents = await get_incidents(client)
    assert len(incidents) == 1
    assert incidents[0]["type"] == "EVIL_TWIN"
    assert incidents[0]["severity"] == "CRITICAL"
    assert incidents[0]["source_mac"] == ATTACKER


async def test_evil_twin_downgraded_encryption(client, sensors, whitelist):
    await send_events(client, sensors[0], [event(CORP_MAC, ssid="CorpWiFi", encryption="Open")])
    incidents = await get_incidents(client)
    assert [i["type"] for i in incidents] == ["EVIL_TWIN"]
    assert incidents[0]["details"]["actual"] == "Open"


async def test_foreign_ssid_is_not_evil_twin(client, sensors, whitelist):
    await send_events(client, sensors[0], [event("12:34:56:78:9A:BC", ssid="Neighbour", rssi=-70)])
    assert await get_incidents(client) == []


# Deauth-флуд
def deauth_frames(n):
    return [event(DEAUTHER, "Deauthentication", rssi=-70, dst_mac="11:22:33:44:55:66") for _ in range(n)]


async def test_deauth_flood_detected(client, sensors, whitelist):
    await send_events(client, sensors[0], deauth_frames(25))
    incidents = await get_incidents(client)
    assert [i["type"] for i in incidents] == ["DEAUTH_FLOOD"]
    assert incidents[0]["severity"] == "HIGH"


async def test_deauth_exactly_at_limit_is_not_flood(client, sensors, whitelist):
    await send_events(client, sensors[0], deauth_frames(20))  # порог: больше 20
    assert await get_incidents(client) == []


async def test_deauth_accumulates_across_batches(client, sensors, whitelist):
    await send_events(client, sensors[0], deauth_frames(12))
    assert await get_incidents(client) == []
    await send_events(client, sensors[0], deauth_frames(12))
    assert len(await get_incidents(client)) == 1


async def test_deauth_counted_per_sensor(client, sensors, whitelist):
    # Один и тот же кадр слышат все сенсоры: 3 x 10 кадров не должны сложиться в 30
    for sensor in sensors:
        await send_events(client, sensor, deauth_frames(10))
    assert await get_incidents(client) == []


# Чужое устройство
@pytest.mark.parametrize("rssi, expected", [(-35, 1), (-49, 1), (-50, 0), (-60, 0)])
async def test_rogue_device_rssi_threshold(client, sensors, whitelist, rssi, expected):
    await send_events(client, sensors[0], [event("66:66:66:66:66:66", "Probe Request", rssi=rssi)])
    incidents = await get_incidents(client)
    assert len(incidents) == expected
    if expected:
        assert incidents[0]["type"] == "ROGUE_DEVICE"
        assert incidents[0]["severity"] == "MEDIUM"


async def test_known_device_with_strong_signal_is_ok(client, sensors, whitelist):
    await send_events(client, sensors[0], [event("11:22:33:44:55:66", "Probe Request", rssi=-35)])
    assert await get_incidents(client) == []


# Дедупликация
async def test_repeat_increments_counter_and_keeps_details(client, sensors, whitelist):
    await send_events(client, sensors[0], [event(ATTACKER, ssid="CorpWiFi", encryption="WPA2", rssi=-60)])
    await send_events(client, sensors[1], [event(ATTACKER, ssid="CorpWiFi", encryption="WPA2", rssi=-55)])
    incidents = await get_incidents(client)
    assert len(incidents) == 1
    assert incidents[0]["occurrences"] == 2
    # Подробности первого обнаружения не перезаписаны
    assert incidents[0]["details"]["rssi"] == -60
    assert incidents[0]["details"]["sensor_id"] == sensors[0]["id"]


async def test_resolved_incident_is_not_reused(client, sensors, whitelist):
    attack = [event(ATTACKER, ssid="CorpWiFi", encryption="WPA2")]
    await send_events(client, sensors[0], attack)
    incident_id = (await get_incidents(client))[0]["id"]
    r = await client.patch(f"/incidents/{incident_id}/status", json={"status": "RESOLVED"})
    assert r.status_code == 200

    await send_events(client, sensors[0], attack)
    assert len(await get_incidents(client)) == 2