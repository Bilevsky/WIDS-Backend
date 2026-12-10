import math
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models import Sensor, TelemetryEvent

MIN_SENSORS = 3


def rssi_to_distance(rssi: float) -> float:
    """Уровень сигнала (dBm) -> расстояние до источника (м)."""
    return 10 ** ((settings.rssi_at_1m - rssi) / (10 * settings.path_loss_n))


def distance_to_rssi(distance: float) -> float:
    """Обратная формула: расстояние (м) -> уровень сигнала (dBm)."""
    return settings.rssi_at_1m - 10 * settings.path_loss_n * math.log10(max(distance, 0.1))


def trilaterate(anchors: list[tuple[float, float, float]]) -> tuple[float, float] | None:
    """Ищет точку (x, y) по списку (x_сенсора, y_сенсора, расстояние).

    Возвращает None, если сенсоров меньше трех или они стоят на одной прямой.
    """
    if len(anchors) < MIN_SENSORS:
        return None

    # Опорный сенсор: самый близкий к источнику
    anchors = sorted(anchors, key=lambda a: a[2])
    x0, y0, d0 = anchors[0]

    # Вычитаем уравнение окружности опорного сенсора из остальных,
    # получаем линейную систему A * (x, y) = b и решаем ее методом наименьших квадратов.
    a11 = a12 = a22 = b1 = b2 = 0.0
    for xi, yi, di in anchors[1:]:
        ax = 2 * (xi - x0)
        ay = 2 * (yi - y0)
        b = d0**2 - di**2 + xi**2 + yi**2 - x0**2 - y0**2
        a11 += ax * ax
        a12 += ax * ay
        a22 += ay * ay
        b1 += ax * b
        b2 += ay * b

    det = a11 * a22 - a12 * a12
    if abs(det) < 1e-6:  # сенсоры на одной прямой
        return None

    x = (b1 * a22 - b2 * a12) / det
    y = (a11 * b2 - a12 * b1) / det
    return x, y


async def locate_mac(session: AsyncSession, mac: str) -> tuple[float, float] | None:
    """Считает координаты источника по данным сенсоров за последние секунды."""
    result = await session.execute(
        select(Sensor.x, Sensor.y, func.avg(TelemetryEvent.rssi))
        .select_from(TelemetryEvent)
        .join(Sensor, Sensor.id == TelemetryEvent.sensor_id)
        .where(
            TelemetryEvent.src_mac == mac,
            TelemetryEvent.received_at
            >= func.now() - timedelta(seconds=settings.locate_window_seconds),
            Sensor.is_active.is_(True),
        )
        .group_by(Sensor.id, Sensor.x, Sensor.y)
    )
    anchors = [(x, y, rssi_to_distance(float(avg))) for x, y, avg in result.all()]
    position = trilaterate(anchors)
    if position is None:
        return None
    return round(position[0], 2), round(position[1], 2)