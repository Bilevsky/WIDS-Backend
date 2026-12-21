import json
import logging
from datetime import UTC, datetime

from app.config import settings
from app.models import Incident
from app.redis_client import redis

logger = logging.getLogger("wids.alerts")

FEED_KEY = "alerts:feed"  # лента оповещений
SEQ_KEY = "alerts:seq"    # счётчик порядковых номеров

SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
TITLES = {
    "EVIL_TWIN": "Evil Twin (поддельная точка доступа)",
    "DEAUTH_FLOOD": "Deauth-флуд",
    "ROGUE_DEVICE": "Чужое устройство",
}


def format_message(incident: dict) -> str:
    if incident["x"] is not None and incident["y"] is not None:
        position = f"примерно ({incident['x']}, {incident['y']}) м"
    else:
        position = "пока не определены"
    reason = (incident.get("details") or {}).get("reason", "-")
    return (
        f"Инцидент #{incident['id']}, важность {incident['severity']}\n"
        f"MAC источника: {incident['source_mac']}\n"
        f"Причина: {reason}\n"
        f"Координаты: {position}"
    )


async def publish_alert(incident: dict) -> dict:
    """Кладёт оповещение в ленту. Забирает его программа на компьютере."""
    alert_id = await redis.incr(SEQ_KEY)
    alert = {
        "id": alert_id,
        "incident_id": incident["id"],
        "type": incident["type"],
        "severity": incident["severity"],
        "source_mac": incident["source_mac"],
        "x": incident["x"],
        "y": incident["y"],
        "title": f"WIDS: {TITLES.get(incident['type'], incident['type'])}",
        "message": format_message(incident),
        "created_at": datetime.now(UTC).isoformat(),
    }
    pipe = redis.pipeline()
    pipe.zadd(FEED_KEY, {json.dumps(alert, ensure_ascii=False): alert_id})
    # храним только последние N оповещений
    pipe.zremrangebyrank(FEED_KEY, 0, -(settings.alert_feed_size + 1))
    await pipe.execute()
    return alert


async def fetch_alerts(after_id: int | None) -> dict:
    """Оповещения с номером больше after_id. Без after_id возвращает только last_id."""
    last_id = int(await redis.get(SEQ_KEY) or 0)  # читаем до выборки, чтобы ничего не потерять
    if after_id is None:
        return {"last_id": last_id, "alerts": []}
    raw = await redis.zrangebyscore(FEED_KEY, f"({after_id}", "+inf")
    return {"last_id": last_id, "alerts": [json.loads(item) for item in raw]}


async def notify_incident(incident: dict) -> None:
    if SEVERITY_RANK[incident["severity"]] < SEVERITY_RANK[settings.alert_min_severity]:
        return

    # Антиспам: ключ создастся, только если его ещё нет (nx=True), и сам исчезнет через 5 минут
    key = f"alert:{incident['type']}:{incident['source_mac']}"
    if not await redis.set(key, "1", nx=True, ex=settings.alert_cooldown_seconds):
        logger.info("Оповещение подавлено антиспамом: %s", key)
        return

    try:
        await publish_alert(incident)
    except Exception:
        await redis.delete(key)  # не получилось: следующая попытка не должна быть заблокирована
        raise


async def alert_about(incident: Incident) -> None:
    """Вызывается движком правил. Сбой оповещения не должен ломать приём телеметрии."""
    data = {
        "id": incident.id,
        "type": incident.type,
        "severity": incident.severity,
        "source_mac": incident.source_mac,
        "x": incident.x,
        "y": incident.y,
        "details": incident.details,
    }
    try:
        await notify_incident(data)
    except Exception:
        logger.exception("Ошибка при создании оповещения")