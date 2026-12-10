"""MITRE ATT&CK endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.mitre import MitreMapping
from app.models.user import User
from app.schemas.mitre import MitreCoverageResponse, MitreMappingResponse, MitreSyncResponse
from app.services.mitre_service import MitreService

router = APIRouter(prefix="/mitre", tags=["mitre"])


@router.get("/mappings", response_model=List[MitreMappingResponse])
def list_mappings(
    platform: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[MitreMapping]:
    """List MITRE ATT&CK mappings."""
    return MitreService(db).list_mappings(platform=platform)


@router.get("/coverage", response_model=MitreCoverageResponse)
def get_coverage(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> MitreCoverageResponse:
    """Return MITRE ATT&CK technique coverage derived strictly from existing detections."""
    return MitreService(db).compute_coverage()


@router.post("/sync", response_model=MitreSyncResponse)
def sync_mitre_csv(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(require_roles("admin", "detection_engineer")),
) -> MitreSyncResponse:
    """Validate and sync mitre/attack-mapping.csv into the database."""
    return MitreService(db).sync_from_csv(
        settings.resolved_mitre_csv_path,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
