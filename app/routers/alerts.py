from fastapi import APIRouter, Depends, Query

from app import alerts
from app.auth import require_viewer
from app.schemas import AlertFeed

router = APIRouter(prefix="/alerts", tags=["alerts"], dependencies=[Depends(require_viewer)])


@router.get("", response_model=AlertFeed)
async def get_alerts(after_id: int | None = Query(default=None, ge=0)):
    """Новые оповещения. Без after_id возвращает только last_id (старт клиента)."""
    return await alerts.fetch_alerts(after_id)