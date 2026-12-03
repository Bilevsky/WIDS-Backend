import logging

from app.detection import run_rules

from fastapi import APIRouter, Depends
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.deps import get_session, rate_limited_sensor
from app.models import Sensor, TelemetryEvent
from app.schemas import TelemetryAccepted, TelemetryBatch


router = APIRouter(prefix="/telemetry", tags=["telemetry"])


logger = logging.getLogger("wids.telemetry")


@router.post("/batch", response_model=TelemetryAccepted, status_code=201)
async def receive_batch(
    data: TelemetryBatch,
    sensor: Sensor = Depends(rate_limited_sensor),
    session: AsyncSession = Depends(get_session),
):
    """Принимает пачку событий, записывает в БД и запускает правила детекции."""
    rows = [{**event.model_dump(), "sensor_id": sensor.id} for event in data.events]
    await session.execute(insert(TelemetryEvent), rows)
    await session.commit()

    try:
        await run_rules(session, sensor, rows)
    except Exception:
        # Телеметрия уже сохранена: сбой правил не возвращает ошибку сенсору
        logger.exception("Ошибка в движке правил")

    return TelemetryAccepted(accepted=len(rows))