from datetime import UTC, datetime, timedelta

import jwt

from app.routers.accounts import MAX_LOGIN_FAILS
from app.security import create_token
from tests.helpers import TEST_PASSWORD, create_user


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


async def login(c, user: dict, password: str | None = None):
    return await c.post(
        "/auth/login",
        data={"username": user["username"], "password": password or TEST_PASSWORD},
    )


# Вход
async def test_login_and_me(make_client):
    user = await create_user("anna", "Analyst")
    anon = await make_client()
    r = await login(anon, user)
    assert r.status_code == 200
    tokens = r.json()
    assert tokens["token_type"] == "bearer"

    me = await anon.get("/auth/me", headers=bearer(tokens["access_token"]))
    assert me.status_code == 200
    assert me.json()["username"] == "anna"
    assert me.json()["role"] == "Analyst"
    assert "password_hash" not in me.json()


async def test_wrong_password_and_unknown_user_look_the_same(make_client):
    user = await create_user("anna", "Viewer")
    anon = await make_client()
    wrong_password = await login(anon, user, "wrong-password")
    unknown_user = await login(anon, {"username": "nobody"})
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json()


async def test_login_is_locked_after_repeated_failures(make_client):
    user = await create_user("bob", "Viewer")
    anon = await make_client()
    for _ in range(MAX_LOGIN_FAILS):
        assert (await login(anon, user, "wrong-password")).status_code == 401
    # Даже верный пароль теперь не пускает
    assert (await login(anon, user)).status_code == 429


async def test_successful_login_resets_failure_counter(make_client):
    user = await create_user("bob", "Viewer")
    anon = await make_client()
    for _ in range(MAX_LOGIN_FAILS - 1):
        await login(anon, user, "wrong-password")
    assert (await login(anon, user)).status_code == 200
    assert (await login(anon, user, "wrong-password")).status_code == 401


async def test_disabled_user_cannot_login(make_client):
    user = await create_user("old", "Viewer", is_active=False)
    anon = await make_client()
    assert (await login(anon, user)).status_code == 401


# Токены
async def test_missing_and_garbage_token(make_client):
    anon = await make_client()
    assert (await anon.get("/auth/me")).status_code == 401
    assert (await anon.get("/auth/me", headers=bearer("garbage"))).status_code == 401


async def test_expired_token_is_rejected(make_client):
    user = await create_user("anna", "Viewer")
    anon = await make_client()
    token, _ = create_token(user["id"], "access", timedelta(seconds=-10))
    assert (await anon.get("/auth/me", headers=bearer(token))).status_code == 401


async def test_token_signed_with_other_key_is_rejected(make_client):
    user = await create_user("anna", "Admin")
    anon = await make_client()
    forged = jwt.encode(
        {
            "sub": str(user["id"]), "type": "access", "jti": "x",
            "exp": datetime.now(UTC) + timedelta(minutes=5),
        },
        "some-other-secret-key-which-is-long-enough-123456",
        algorithm="HS256",
    )
    assert (await anon.get("/auth/me", headers=bearer(forged))).status_code == 401


async def test_token_types_are_not_interchangeable(make_client):
    user = await create_user("anna", "Viewer")
    anon = await make_client()
    tokens = (await login(anon, user)).json()
    # refresh нельзя использовать как access
    assert (await anon.get("/auth/me", headers=bearer(tokens["refresh_token"]))).status_code == 401
    # access нельзя использовать для обновления
    r = await anon.post("/auth/refresh", json={"refresh_token": tokens["access_token"]})
    assert r.status_code == 401


async def test_refresh_token_is_single_use(make_client):
    user = await create_user("anna", "Viewer")
    anon = await make_client()
    old = (await login(anon, user)).json()

    r = await anon.post("/auth/refresh", json={"refresh_token": old["refresh_token"]})
    assert r.status_code == 200
    new = r.json()
    assert (await anon.get("/auth/me", headers=bearer(new["access_token"]))).status_code == 200

    # Повторное использование старого токена отклоняется
    r = await anon.post("/auth/refresh", json={"refresh_token": old["refresh_token"]})
    assert r.status_code == 401
    # Новый работает
    r = await anon.post("/auth/refresh", json={"refresh_token": new["refresh_token"]})
    assert r.status_code == 200


async def test_logout_revokes_refresh_token(make_client):
    user = await create_user("anna", "Viewer")
    anon = await make_client()
    tokens = (await login(anon, user)).json()
    r = await anon.post("/auth/logout", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 204
    r = await anon.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401


async def test_deactivated_user_loses_access_immediately(client, make_client):
    user = await create_user("dave", "Analyst")
    anon = await make_client()
    tokens = (await login(anon, user)).json()
    assert (await anon.get("/auth/me", headers=bearer(tokens["access_token"]))).status_code == 200

    r = await client.patch(f"/users/{user['id']}", json={"is_active": False})
    assert r.status_code == 200

    assert (await anon.get("/auth/me", headers=bearer(tokens["access_token"]))).status_code == 401
    r = await anon.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401


# Управление пользователями
async def test_admin_creates_user_who_can_login(client, make_client):
    r = await client.post(
        "/users", json={"username": "newbie", "password": "Long-enough-1", "role": "Analyst"}
    )
    assert r.status_code == 201
    assert r.json()["role"] == "Analyst"
    assert "password" not in r.json() and "password_hash" not in r.json()

    anon = await make_client()
    r = await anon.post("/auth/login", data={"username": "newbie", "password": "Long-enough-1"})
    assert r.status_code == 200


async def test_user_validation(client):
    base = {"username": "newbie", "password": "Long-enough-1"}
    assert (await client.post("/users", json={**base, "password": "short"})).status_code == 422
    assert (await client.post("/users", json={**base, "role": "Boss"})).status_code == 422
    assert (await client.post("/users", json={**base, "username": "bad name!"})).status_code == 422
    assert (await client.post("/users", json=base)).status_code == 201
    assert (await client.post("/users", json=base)).status_code == 409


async def test_admin_cannot_demote_or_disable_self(client):
    me = (await client.get("/auth/me")).json()
    r = await client.patch(f"/users/{me['id']}", json={"role": "Viewer"})
    assert r.status_code == 400
    r = await client.patch(f"/users/{me['id']}", json={"is_active": False})
    assert r.status_code == 400


async def test_password_reset_by_admin(client, make_client):
    user = await create_user("erin", "Viewer")
    r = await client.patch(f"/users/{user['id']}", json={"password": "Brand-new-pass-1"})
    assert r.status_code == 200
    anon = await make_client()
    assert (await login(anon, user)).status_code == 401  # старый пароль больше не работает
    r = await anon.post("/auth/login", data={"username": "erin", "password": "Brand-new-pass-1"})
    assert r.status_code == 200