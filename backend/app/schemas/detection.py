"""Detection lifecycle schemas."""

from __future__ import annotations

from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, Field

SeverityType = Literal["low", "medium", "high", "critical"]
DetectionStatusType = Literal["draft", "enabled", "disabled", "deprecated"]


class DetectionBase(BaseModel):
    detection_id: str = Field(
        ...,
        min_length=4,
        max_length=64,
        pattern=r"^[A-Z0-9][A-Z0-9_-]{3,63}$",
        description="Unique uppercase identifier such as SENTINELX-WIN-001",
    )
    name: str = Field(..., min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    platform: str = Field(..., min_length=2, max_length=64)
    category: str = Field(default="General", min_length=2, max_length=100)
    spl_query: str = Field(..., min_length=3, max_length=20000)
    severity: SeverityType = "medium"
    mitre_tactic: str = Field(default="", max_length=120)
    mitre_technique: str = Field(default="", max_length=120)
    author: str = Field(default="SentinelX", min_length=2, max_length=120)
    status: DetectionStatusType = "enabled"
    false_positive_considerations: str = Field(default="", max_length=4000)
    required_telemetry: str = Field(default="", max_length=2000)
    known_limitations: str = Field(default="", max_length=4000)


class DetectionCreate(DetectionBase):
    change_summary: str = Field(default="Initial version", max_length=255)


class DetectionUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, max_length=4000)
    platform: Optional[str] = Field(default=None, min_length=2, max_length=64)
    category: Optional[str] = Field(default=None, min_length=2, max_length=100)
    spl_query: Optional[str] = Field(default=None, min_length=3, max_length=20000)
    severity: Optional[SeverityType] = None
    mitre_tactic: Optional[str] = Field(default=None, max_length=120)
    mitre_technique: Optional[str] = Field(default=None, max_length=120)
    author: Optional[str] = Field(default=None, min_length=2, max_length=120)
    status: Optional[DetectionStatusType] = None
    false_positive_considerations: Optional[str] = Field(default=None, max_length=4000)
    required_telemetry: Optional[str] = Field(default=None, max_length=2000)
    known_limitations: Optional[str] = Field(default=None, max_length=4000)
    change_summary: str = Field(default="Updated detection", max_length=255)


class DetectionVersionResponse(BaseModel):
    id: int
    version: int
    name: str
    description: str
    spl_query: str
    severity: str
    status: str
    change_summary: str
    changed_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class DetectionResponse(BaseModel):
    id: int
    detection_id: str
    name: str
    description: str
    platform: str
    category: str
    spl_query: str
    severity: str
    mitre_tactic: str
    mitre_technique: str
    author: str
    version: int
    status: str
    false_positive_considerations: str
    required_telemetry: str
    known_limitations: str
    source_file: Optional[str]
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class DetectionValidationResult(BaseModel):
    detection_id: str
    valid: bool
    errors: List[str]
    warnings: List[str]


class DetectionImportRequest(BaseModel):
    format: Literal["json", "yaml"] = "json"
    content: str = Field(..., min_length=5, max_length=50000)
    overwrite: bool = False


class DetectionExportResponse(BaseModel):
    detection_id: str
    version: int
    spl_filename: str
    spl_content: str
    metadata: dict


class RepoSyncResponse(BaseModel):
    detections_imported: int
    detections_skipped: int
    mitre_rows_synced: int
    warnings: List[str]
