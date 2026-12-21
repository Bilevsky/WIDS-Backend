from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import require_analyst, require_viewer
from app.deps import get_session
from app.models import Incident, IncidentComment, User
from app.schemas import (
    CommentCreate,
    CommentRead,
    IncidentRead,
    IncidentSeverity,
    IncidentStatus,
    IncidentStatusUpdate,
    IncidentType,
    normalize_mac,
)

router = APIRouter(prefix="/incidents", tags=["incidents"], dependencies=[Depends(require_viewer)])


async def get_incident_or_404(session: AsyncSession, incident_id: int) -> Incident:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Инцидент не найден")
    return incident


@router.get("", response_model=list[IncidentRead])
async def list_incidents(
    status: IncidentStatus | None = None,
    incident_type: IncidentType | None = Query(default=None, alias="type"),
    severity: IncidentSeverity | None = None,
    source_mac: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_session),
):
    """Список инцидентов, новые сверху. Все фильтры необязательные."""
    query = select(Incident).order_by(Incident.created_at.desc(), Incident.id.desc())
    if status:
        query = query.where(Incident.status == status)
    if incident_type:
        query = query.where(Incident.type == incident_type)
    if severity:
        query = query.where(Incident.severity == severity)
    if source_mac:
        try:
            query = query.where(Incident.source_mac == normalize_mac(source_mac))
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
    result = await session.execute(query.limit(limit).offset(offset))
    return result.scalars().all()


@router.get("/{incident_id}", response_model=IncidentRead)
async def get_incident(incident_id: int, session: AsyncSession = Depends(get_session)):
    return await get_incident_or_404(session, incident_id)


@router.patch("/{incident_id}/status", response_model=IncidentRead, dependencies=[Depends(require_analyst)])
async def update_status(
    incident_id: int,
    data: IncidentStatusUpdate,
    session: AsyncSession = Depends(get_session),
):
    incident = await get_incident_or_404(session, incident_id)
    incident.status = data.status
    await session.commit()
    await session.refresh(incident)
    return incident


@router.post("/{incident_id}/comments", response_model=CommentRead, status_code=201)
async def add_comment(
    incident_id: int,
    data: CommentCreate,
    user: User = Depends(require_analyst),
    session: AsyncSession = Depends(get_session),
):
    incident = await get_incident_or_404(session, incident_id)
    comment = IncidentComment(
        incident_id=incident.id, user_id=user.id, author=user.username, text=data.text
    )
    session.add(comment)
    await session.commit()
    await session.refresh(comment)
    return comment


@router.get("/{incident_id}/comments", response_model=list[CommentRead])
async def list_comments(incident_id: int, session: AsyncSession = Depends(get_session)):
    await get_incident_or_404(session, incident_id)
    result = await session.execute(
        select(IncidentComment)
        .where(IncidentComment.incident_id == incident_id)
        .order_by(IncidentComment.id)
    )
    return result.scalars().all()