import math

import pytest

from app.triangulation import distance_to_rssi
from tests.helpers import event, get_incidents, send_events

ATTACKER_MAC = "DE:AD:BE:EF:00:01"
ATTACKER_POS = (8.0, 6.0)


def rssi_at(sensor) -> int:
    """Какой RSSI услышал бы сенсор от атакующего (без шума)."""
    return round(distance_to_rssi(math.dist((sensor["x"], sensor["y"]), ATTACKER_POS)))


def attack_from(sensor, rssi=None):
    return [event(ATTACKER_MAC, ssid="CorpWiFi", encryption="Open",
                  rssi=rssi if rssi is not None else rssi_at(sensor))]


async def test_three_sensors_locate_attacker(client, sensors, whitelist):
    for sensor in sensors:
        await send_events(client, sensor, attack_from(sensor))
    incident = (await get_incidents(client))[0]
    assert incident["x"] == pytest.approx(ATTACKER_POS[0], abs=1.0)
    assert incident["y"] == pytest.approx(ATTACKER_POS[1], abs=1.0)


async def test_two_sensors_are_not_enough(client, sensors, whitelist):
    for sensor in sensors[:2]:
        await send_events(client, sensor, attack_from(sensor))
    incident = (await get_incidents(client))[0]
    assert incident["x"] is None
    assert incident["y"] is None


async def test_coordinates_are_not_overwritten(client, sensors, whitelist):
    for sensor in sensors:
        await send_events(client, sensor, attack_from(sensor))
    before = (await get_incidents(client))[0]

    await send_events(client, sensors[0], attack_from(sensors[0], rssi=-95))
    after = (await get_incidents(client))[0]
    assert after["occurrences"] == before["occurrences"] + 1
    assert (after["x"], after["y"]) == (before["x"], before["y"])