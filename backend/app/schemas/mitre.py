"""MITRE ATT&CK mapping and coverage schemas."""

from __future__ import annotations

from typing import List

from pydantic import BaseModel


class MitreMappingResponse(BaseModel):
    id: int
    detection_id: str
    detection_name: str
    platform: str
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str
    sub_technique_id: str
    sub_technique_name: str

    model_config = {"from_attributes": True}


class MitreTechniqueCoverage(BaseModel):
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str
    sub_technique_id: str
    sub_technique_name: str
    detection_ids: List[str]
    enabled_detection_count: int


class MitreCoverageResponse(BaseModel):
    total_mappings: int
    covered_techniques_count: int
    items: List[MitreTechniqueCoverage]


class MitreSyncResponse(BaseModel):
    rows_processed: int
    rows_upserted: int
