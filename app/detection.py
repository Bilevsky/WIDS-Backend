import logging
import time
import uuid
from collections import Counter

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerts import alert_about
from app.models import Incident, Sensor, WhitelistAP, WhitelistDevice
from app.redis_client import redis
from app.triangulation import locate_mac

logger = logging.getLogger("wids.detection")

DEAUTH_LIMIT = 20      # больше стольких кадров
DEAUTH_WINDOW = 10     # за столько секунд
ROGUE_RSSI = -50       # сигнал сильнее этого значения считается «рядом»

# Чем больше число, тем надёжнее шифрование
ENC_RANK = {"Open": 0, "WEP": 1, "WPA2": 2, "WPA3": 3}

OPEN_STATUSES = ("NEW", "IN_PROGRESS")


async def count_deauth_in_window(sensor_id: int, mac: str, n: int) -> int:
    """Записывает n кадров deauth и возвращает, сколько их было за последние 10 секунд."""
    key = f"deauth:{sensor_id}:{mac}"
    now = time.time()
    pipe = redis.pipeline()
    pipe.zremrangebyscore(key, 0, now - DEAUTH_WINDOW)  # убирает устаревшие
    pipe.zadd(key, {f"{now}:{uuid.uuid4().hex}": now for _ in range(n)})  # добавляет новые
    pipe.zcard(key)  # подсчет, сколько осталось
    pipe.expire(key, DEAUTH_WINDOW * 2)  # ключ сам исчезнет, если сенсор замолчит
    _, _, total, _ = await pipe.execute()
    return total


async def register_incident(
    session: AsyncSession, type_: str, severity: str, source_mac: str, details: dict
) -> tuple[Incident, bool]:
    """Создаёт инцидент или, если такой уже открыт, увеличивает его счётчик."""
    # Блокировка в Redis: чтобы не было 3 одинаковых инцидентов от 3 сенсоров 
    async with redis.lock(f"lock:incident:{type_}:{source_mac}", timeout=5):
        result = await session.execute(
            select(Incident).where(
                Incident.type == type_,
                Incident.source_mac == source_mac,
                Incident.status.in_(OPEN_STATUSES),
            )
        )
        incident = result.scalars().first()
        created = incident is None
        if created:
            incident = Incident(
                type=type_,
                severity=severity,
                source_mac=source_mac,
                details=details,
                occurrences=1,
            )
            session.add(incident)
        else:
            incident.occurrences += 1
        await session.commit()
        await session.refresh(incident)
    return incident, created

async def try_locate(session: AsyncSession, incident: Incident) -> None:
    """Если координаты еще не известны, пробует рассчитать их и сохранить в инцидент."""
    position = await locate_mac(session, incident.source_mac)
    if position is None:
        return  # сенсоров пока меньше трех, попробуем при следующей пачке
    incident.x, incident.y = position
    await session.commit()
    logger.warning(
        "Инцидент #%s: источник примерно в точке (%.1f, %.1f)",
        incident.id, incident.x, incident.y,
    )

async def run_rules(session: AsyncSession, sensor: Sensor, events: list[dict]) -> None:
    """Проверяет пачку событий по всем правилам и создаёт инциденты."""
    # Белые списки
    aps = (await session.execute(select(WhitelistAP))).scalars().all()
    corp_ssids = {ap.ssid for ap in aps}
    ap_by_key = {(ap.ssid, ap.mac): ap for ap in aps}
    device_macs = set((await session.execute(select(WhitelistDevice.mac))).scalars().all())
    known_macs = {ap.mac for ap in aps} | device_macs

    # MAC даёт максимум один инцидент за пачку.
    findings: dict[tuple[str, str], tuple[str, dict]] = {}

    for e in events:
        mac = e["src_mac"]

        # Правило 1: Evil Twin
        if e["frame_type"] == "Beacon" and e.get("ssid") in corp_ssids:
            ap = ap_by_key.get((e["ssid"], mac))
            if ap is None:
                findings.setdefault(("EVIL_TWIN", mac), ("CRITICAL", {
                    "reason": "Корпоративный SSID с MAC, которого нет в белом списке",
                    "ssid": e["ssid"], "encryption": e.get("encryption"),
                    "rssi": e["rssi"], "sensor_id": sensor.id,
                }))
            elif e.get("encryption") and ENC_RANK[e["encryption"]] < ENC_RANK[ap.encryption]:
                findings.setdefault(("EVIL_TWIN", mac), ("CRITICAL", {
                    "reason": "Шифрование слабее, чем в белом списке",
                    "ssid": e["ssid"], "expected": ap.encryption,
                    "actual": e["encryption"], "rssi": e["rssi"], "sensor_id": sensor.id,
                }))

        # Правило 3: чужое устройство (Evil Twin уже объясняет этот MAC, второй инцидент не нужен)
        if (
            e["rssi"] > ROGUE_RSSI
            and mac not in known_macs
            and ("EVIL_TWIN", mac) not in findings
        ):
            findings.setdefault(("ROGUE_DEVICE", mac), ("MEDIUM", {
                "reason": f"Неизвестный MAC с сигналом сильнее {ROGUE_RSSI} dBm",
                "rssi": e["rssi"], "frame_type": e["frame_type"], "sensor_id": sensor.id,
            }))

    # Правило 2: Deauth-флуд (считает кадры по каждому MAC)
    deauth_counts = Counter(
        e["src_mac"] for e in events if e["frame_type"] == "Deauthentication"
    )
    for mac, n in deauth_counts.items():
        total = await count_deauth_in_window(sensor.id, mac, n)
        if total > DEAUTH_LIMIT:
            findings[("DEAUTH_FLOOD", mac)] = ("HIGH", {
                "reason": f"{total} кадров deauth за {DEAUTH_WINDOW} секунд",
                "frames_in_window": total, "sensor_id": sensor.id,
            })

    for (type_, mac), (severity, details) in findings.items():
        incident, created = await register_incident(session, type_, severity, mac, details)
        if created:
            logger.warning("Новый инцидент #%s %s от %s", incident.id, type_, mac)
        if incident.x is None:
            await try_locate(session, incident)
        if created:
            await alert_about(incident)  # оповещаем только о новых инцидентах