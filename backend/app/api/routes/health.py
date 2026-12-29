from fastapi import APIRouter

from app.core.config import settings

router = APIRouter(tags=["health"])


# Uptime monitors often ask with HEAD. Neither route touches the database, so
# a monitor does not keep a hosted database awake.
@router.get("/health")
@router.head("/health", include_in_schema=False)
@router.get("/api/health", include_in_schema=False)
@router.head("/api/health", include_in_schema=False)
async def health() -> dict[str, str]:
    return {"status": "ok", "app": settings.APP_NAME}
