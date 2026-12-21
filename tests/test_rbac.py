import pytest

from tests.helpers import event, get_incidents, send_events

LEVEL = {"Viewer": 1, "Analyst": 2, "Admin": 3}
ROLES = ["Viewer", "Analyst", "Admin"]

# метод, адрес, тело запроса, минимальная роль
CASES = [
    ("GET", "/alerts", None, "Viewer"),
    ("GET", "/sensors", None, "Viewer"),
    ("GET", "/whitelist/aps", None, "Viewer"),
    ("GET", "/incidents", None, "Viewer"),
    ("POST", "/sensors", {"name": "x", "x": 1, "y": 1}, "Admin"),
    ("POST", "/whitelist/devices", {"mac": "11:22:33:44:55:99"}, "Admin"),
    ("GET", "/users", None, "Admin"),
]


@pytest.mark.parametrize("method, url, body, minimum", CASES)
async def test_anonymous_gets_401(make_client, method, url, body, minimum):
    anon = await make_client()
    r = await anon.request(method, url, json=body)
    assert r.status_code == 401


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("method, url, body, minimum", CASES)
async def test_access_matrix(make_client, role, method, url, body, minimum):
    c = await make_client(role)
    r = await c.request(method, url, json=body)
    if LEVEL[role] >= LEVEL[minimum]:
        assert r.status_code < 400, r.text
    else:
        assert r.status_code == 403


async def test_incident_actions_by_role(client, sensors, whitelist, make_client):
    await send_events(client, sensors[0], [event("66:66:66:66:66:66", "Probe Request", rssi=-35)])
    incident_id = (await get_incidents(client))[0]["id"]
    viewer = await make_client("Viewer")
    analyst = await make_client("Analyst")

    # Viewer только смотрит
    assert (await viewer.get(f"/incidents/{incident_id}")).status_code == 200
    r = await viewer.patch(f"/incidents/{incident_id}/status", json={"status": "RESOLVED"})
    assert r.status_code == 403
    r = await viewer.post(f"/incidents/{incident_id}/comments", json={"text": "x"})
    assert r.status_code == 403

    # Analyst разбирает инциденты, автор комментария берётся из токена
    r = await analyst.patch(f"/incidents/{incident_id}/status", json={"status": "IN_PROGRESS"})
    assert r.status_code == 200
    r = await analyst.post(f"/incidents/{incident_id}/comments", json={"text": "Проверил"})
    assert r.status_code == 201
    assert r.json()["author"] == "analyst-user"


async def test_analyst_cannot_manage_sensors_and_whitelist(sensors, make_client):
    analyst = await make_client("Analyst")
    sensor_id = sensors[0]["id"]
    assert (await analyst.patch(f"/sensors/{sensor_id}", json={"name": "z"})).status_code == 403
    assert (await analyst.post(f"/sensors/{sensor_id}/rotate-key")).status_code == 403
    assert (await analyst.delete(f"/sensors/{sensor_id}")).status_code == 403
    assert (await analyst.delete("/whitelist/aps/1")).status_code == 403


async def test_sensor_endpoints_work_with_api_key_without_jwt(sensors, make_client):
    anon = await make_client()
    key = {"X-API-Key": sensors[0]["api_key"]}
    assert (await anon.get("/sensors/me", headers=key)).status_code == 200
    r = await anon.post(
        "/telemetry/batch",
        json={"events": [event("11:22:33:44:55:66", "Probe Request", rssi=-60)]},
        headers=key,
    )
    assert r.status_code == 201


async def test_jwt_cannot_replace_sensor_key(make_client):
    admin = await make_client("Admin")
    r = await admin.post("/telemetry/batch", json={"events": [event("11:22:33:44:55:66")]})
    assert r.status_code in (401, 403)  # человеческий токен не заменяет ключ сенсора