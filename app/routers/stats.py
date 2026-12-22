from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, distinct, extract, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import require_viewer
from app.deps import get_session
from app.models import Incident, Sensor, TelemetryEvent, WhitelistAP, WhitelistDevice
from app.schemas import (
    AttacksByHour,
    ChannelLoad,
    ChannelStats,
    FrameType,
    HourBucket,
    OverviewStats,
    TopMac,
)

router = APIRouter(prefix="/stats", tags=["stats"], dependencies=[Depends(require_viewer)])

OPEN_STATUSES = ("NEW", "IN_PROGRESS")


async def group_counts(session: AsyncSession, column) -> dict[str, int]:
    """SELECT column, COUNT(*) ... GROUP BY column -> {значение: количество}."""
    result = await session.execute(select(column, func.count()).group_by(column))
    return {key: count for key, count in result.all()}


@router.get("/overview", response_model=OverviewStats)
async def overview(session: AsyncSession = Depends(get_session)):
    """Общая сводка по системе."""
    events_total, unique_macs, avg_rssi, events_last_hour = (
        await session.execute(
            select(
                func.count(),
                func.count(distinct(TelemetryEvent.src_mac)),
                func.avg(TelemetryEvent.rssi),
                func.count().filter(
                    TelemetryEvent.received_at >= func.now() - timedelta(hours=1)
                ),
            )
        )
    ).one()

    sensors_total, sensors_active = (
        await session.execute(
            select(func.count(), func.count().filter(Sensor.is_active.is_(True)))
        )
    ).one()

    by_status = await group_counts(session, Incident.status)
    by_type = await group_counts(session, Incident.type)
    by_severity = await group_counts(session, Incident.severity)

    return OverviewStats(
        events_total=events_total,
        events_last_hour=events_last_hour,
        unique_macs=unique_macs,
        avg_rssi=round(float(avg_rssi), 1) if avg_rssi is not None else None,
        sensors_total=sensors_total,
        sensors_active=sensors_active,
        incidents_total=sum(by_status.values()),
        incidents_open=sum(by_status.get(s, 0) for s in OPEN_STATUSES),
        incidents_by_status=by_status,
        incidents_by_type=by_type,
        incidents_by_severity=by_severity,
    )


@router.get("/top-macs", response_model=list[TopMac])
async def top_macs(
    hours: int = Query(default=24, ge=1, le=720, description="за сколько последних часов"),
    limit: int = Query(default=10, ge=1, le=100),
    frame_type: FrameType | None = Query(default=None, description="только кадры этого типа"),
    session: AsyncSession = Depends(get_session),
):
    """Самые «шумные» MAC-адреса: у кого больше всего кадров в эфире."""
    events = func.count().label("events")
    query = (
        select(
            TelemetryEvent.src_mac,
            events,
            func.count(distinct(TelemetryEvent.sensor_id)),
            func.avg(TelemetryEvent.rssi),
            func.max(TelemetryEvent.rssi),
            func.min(TelemetryEvent.rssi),
            func.min(TelemetryEvent.received_at),
            func.max(TelemetryEvent.received_at),
        )
        .where(TelemetryEvent.received_at >= func.now() - timedelta(hours=hours))
        .group_by(TelemetryEvent.src_mac)
        .order_by(desc(events), TelemetryEvent.src_mac)
        .limit(limit)
    )
    if frame_type:
        query = query.where(TelemetryEvent.frame_type == frame_type)
    rows = (await session.execute(query)).all()

    # Какие из найденных MAC есть в белых списках
    macs = [row[0] for row in rows]
    known: set[str] = set()
    if macs:
        known |= set((await session.execute(
            select(WhitelistAP.mac).where(WhitelistAP.mac.in_(macs)))).scalars())
        known |= set((await session.execute(
            select(WhitelistDevice.mac).where(WhitelistDevice.mac.in_(macs)))).scalars())

    return [
        TopMac(
            mac=mac, events=count, sensors_seen=sensors_seen,
            avg_rssi=round(float(avg), 1), max_rssi=max_rssi, min_rssi=min_rssi,
            first_seen=first_seen, last_seen=last_seen, known=mac in known,
        )
        for mac, count, sensors_seen, avg, max_rssi, min_rssi, first_seen, last_seen in rows
    ]


@router.get("/attacks-by-hour", response_model=AttacksByHour)
async def attacks_by_hour(
    days: int = Query(default=7, ge=1, le=365, description="за сколько последних дней"),
    tz_offset: int = Query(default=0, ge=-12, le=14, description="сдвиг от UTC в часах"),
    session: AsyncSession = Depends(get_session),
):
    """Сколько инцидентов приходится на каждый час суток (0-23)."""
    local_time = func.timezone("UTC", Incident.created_at) + timedelta(hours=tz_offset)
    hour = extract("hour", local_time).label("hour")
    query = (
        select(
            hour,
            Incident.type,
            func.count(),
            func.coalesce(func.sum(Incident.occurrences), 0),
        )
        .where(Incident.created_at >= func.now() - timedelta(days=days))
        .group_by(text("hour"), Incident.type)
    )
    rows = (await session.execute(query)).all()

    # Все 24 часа должны быть в ответе, даже если в них не было атак
    buckets = {h: {"incidents": 0, "detections": 0, "by_type": {}} for h in range(24)}
    for h, type_, count, detections in rows:
        bucket = buckets[int(h)]
        bucket["incidents"] += count
        bucket["detections"] += int(detections)
        bucket["by_type"][type_] = count

    total = sum(b["incidents"] for b in buckets.values())
    peak = max(buckets, key=lambda h: buckets[h]["incidents"]) if total else None
    return AttacksByHour(
        days=days,
        tz_offset=tz_offset,
        total_incidents=total,
        peak_hour=peak,
        hours=[HourBucket(hour=h, **buckets[h]) for h in range(24)],
    )


@router.get("/channels", response_model=ChannelStats)
async def channels(
    minutes: int = Query(default=60, ge=1, le=10080, description="за сколько последних минут"),
    session: AsyncSession = Depends(get_session),
):
    """Загруженность Wi-Fi каналов: сколько кадров, точек доступа и устройств на каждом."""
    query = (
        select(
            TelemetryEvent.channel,
            func.count(),
            func.count(distinct(TelemetryEvent.src_mac)).filter(
                TelemetryEvent.frame_type == "Beacon"
            ),
            func.count(distinct(TelemetryEvent.src_mac)),
            func.count(distinct(TelemetryEvent.ssid)),
            func.avg(TelemetryEvent.rssi),
        )
        .where(
            TelemetryEvent.channel.is_not(None),
            TelemetryEvent.received_at >= func.now() - timedelta(minutes=minutes),
        )
        .group_by(TelemetryEvent.channel)
        .order_by(TelemetryEvent.channel)
    )
    rows = (await session.execute(query)).all()

    total = sum(row[1] for row in rows)
    result = [
        ChannelLoad(
            channel=channel,
            events=count,
            share_percent=round(count * 100 / total, 1),
            access_points=aps,
            devices=devices,
            networks=networks,
            avg_rssi=round(float(avg), 1),
        )
        for channel, count, aps, devices, networks, avg in rows
    ]
    busiest = max(result, key=lambda c: c.events).channel if result else None
    return ChannelStats(
        minutes=minutes, total_events=total, busiest_channel=busiest, channels=result
    )