"""Detection management lifecycle endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.detection import Detection, DetectionVersion
from app.models.user import User
from app.schemas.detection import (
    DetectionCreate,
    DetectionExportResponse,
    DetectionImportRequest,
    DetectionResponse,
    DetectionUpdate,
    DetectionValidationResult,
    DetectionVersionResponse,
    RepoSyncResponse,
)
from app.services.detection_service import DetectionService

router = APIRouter(prefix="/detections", tags=["detections"])

WRITE_ROLES = ("admin", "detection_engineer")


@router.get("", response_model=List[DetectionResponse])
def list_detections(
    platform: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[Detection]:
    """List detections with optional platform, status, severity, and text filtering."""
    return DetectionService(db).list_detections(
        platform=platform,
        status_filter=status_filter,
        severity=severity,
        search=search,
    )


@router.post("", response_model=DetectionResponse, status_code=status.HTTP_201_CREATED)
def create_detection(
    payload: DetectionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
) -> Detection:
    """Create a new detection rule with initial version 1 snapshot."""
    return DetectionService(db).create_detection(
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/import", response_model=DetectionResponse, status_code=status.HTTP_201_CREATED)
def import_detection(
    payload: DetectionImportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
) -> Detection:
    """Safely import a detection definition from JSON or YAML."""
    return DetectionService(db).import_detection(
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/sync-repo", response_model=RepoSyncResponse)
def sync_repository_artifacts(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
) -> RepoSyncResponse:
    """Import canonical .spl rules and MITRE CSV from repository files without modifying them."""
    return DetectionService(db).sync_from_repository(
        detections_dir=settings.resolved_detections_dir,
        mitre_csv_path=settings.resolved_mitre_csv_path,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.get("/{detection_id}", response_model=DetectionResponse)
def get_detection(
    detection_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> Detection:
    """Retrieve a single detection by its detection_id."""
    return DetectionService(db).get_detection(detection_id)


@router.patch("/{detection_id}", response_model=DetectionResponse)
def update_detection(
    detection_id: str,
    payload: DetectionUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
) -> Detection:
    """Update a detection and record a new immutable version snapshot."""
    return DetectionService(db).update_detection(
        detection_id,
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/{detection_id}/enable", response_model=DetectionResponse)
def enable_detection(
    detection_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
) -> Detection:
    """Enable a detection rule."""
    return DetectionService(db).set_status(
        detection_id,
        "enabled",
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/{detection_id}/disable", response_model=DetectionResponse)
def disable_detection(
    detection_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
) -> Detection:
    """Disable a detection rule."""
    return DetectionService(db).set_status(
        detection_id,
        "disabled",
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.get("/{detection_id}/versions", response_model=List[DetectionVersionResponse])
def list_detection_versions(
    detection_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[DetectionVersion]:
    """List version history for a detection."""
    return DetectionService(db).get_versions(detection_id)


@router.post("/{detection_id}/validate", response_model=DetectionValidationResult)
def validate_detection(
    detection_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> DetectionValidationResult:
    """Validate detection SPL safety and metadata completeness."""
    return DetectionService(db).validate_detection(detection_id)


@router.get("/{detection_id}/export", response_model=DetectionExportResponse)
def export_detection(
    detection_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> DetectionExportResponse:
    """Export a detection's SPL content and structured metadata."""
    return DetectionService(db).export_detection(detection_id)
