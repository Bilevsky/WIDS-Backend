from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.auth import ensure_first_admin
from app.routers import (
    accounts,
    alerts,
    incidents,
    sensors,
    stats,
    telemetry,
    users,
    whitelist,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await ensure_first_admin()  # при первом запуске создаёт администратора
    yield


app = FastAPI(title="WIDS Backend", lifespan=lifespan)

app.include_router(accounts.router)
app.include_router(users.router)
app.include_router(sensors.router)
app.include_router(whitelist.router)
app.include_router(telemetry.router)
app.include_router(incidents.router)
app.include_router(alerts.router)
app.include_router(stats.router)

@app.get("/health")
async def health():
    return {"status": "ok"}