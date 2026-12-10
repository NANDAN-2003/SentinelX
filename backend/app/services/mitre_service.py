"""MITRE ATT&CK CSV validation, sync, and coverage calculation service."""

from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.mitre import MitreMapping
from app.repositories.detection_repo import DetectionRepository
from app.repositories.mitre_repo import MitreRepository
from app.schemas.mitre import MitreCoverageResponse, MitreSyncResponse, MitreTechniqueCoverage
from app.services.audit_service import AuditService

EXPECTED_MITRE_HEADERS = [
    "detection_id",
    "detection_name",
    "platform",
    "tactic_id",
    "tactic_name",
    "technique_id",
    "technique_name",
    "sub_technique_id",
    "sub_technique_name",
]


class MitreService:
    """Validates canonical MITRE CSV mappings and computes verified detection coverage."""

    def __init__(self, db: Session) -> None:
        self.repo = MitreRepository(db)
        self.detection_repo = DetectionRepository(db)
        self.audit = AuditService(db)

    def list_mappings(self, platform: Optional[str] = None) -> List[MitreMapping]:
        return self.repo.list_all(platform=platform)

    def parse_csv(self, csv_path: Path) -> List[Dict[str, str]]:
        if not csv_path.exists():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"MITRE mapping CSV not found at {csv_path.name}.",
            )
        with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames != EXPECTED_MITRE_HEADERS:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=(
                        "Invalid MITRE CSV schema. Expected headers: "
                        + ",".join(EXPECTED_MITRE_HEADERS)
                    ),
                )
            rows: List[Dict[str, str]] = []
            for idx, row in enumerate(reader, start=2):
                cleaned = {key: (row.get(key) or "").strip() for key in EXPECTED_MITRE_HEADERS}
                if (
                    not cleaned["detection_id"]
                    or not cleaned["tactic_id"]
                    or not cleaned["technique_id"]
                ):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"MITRE CSV row {idx} is missing required IDs.",
                    )
                rows.append(cleaned)
            return rows

    def sync_from_csv(
        self,
        csv_path: Path,
        actor_username: str = "system",
        actor_role: str = "system",
    ) -> MitreSyncResponse:
        rows = self.parse_csv(csv_path)
        upserted = 0
        for row in rows:
            mapping = MitreMapping(**row)
            self.repo.upsert_mapping(mapping)
            upserted += 1

        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="mitre.sync",
            resource_type="mitre_mapping",
            resource_id=csv_path.name,
            details={"rows_processed": len(rows), "rows_upserted": upserted},
        )
        return MitreSyncResponse(rows_processed=len(rows), rows_upserted=upserted)

    def compute_coverage(self) -> MitreCoverageResponse:
        """Compute coverage strictly from mappings backed by actual detections in DB."""
        mappings = self.repo.list_all()
        detections = {d.detection_id: d for d in self.detection_repo.list_filtered()}

        grouped: Dict[Tuple[str, str, str, str, str, str], List[str]] = defaultdict(list)
        for m in mappings:
            if m.detection_id not in detections:
                # Never claim coverage without an actual detection record
                continue
            key = (
                m.tactic_id,
                m.tactic_name,
                m.technique_id,
                m.technique_name,
                m.sub_technique_id,
                m.sub_technique_name,
            )
            if m.detection_id not in grouped[key]:
                grouped[key].append(m.detection_id)

        items: List[MitreTechniqueCoverage] = []
        for key, det_ids in sorted(grouped.items()):
            enabled_count = sum(1 for did in det_ids if detections[did].status == "enabled")
            items.append(
                MitreTechniqueCoverage(
                    tactic_id=key[0],
                    tactic_name=key[1],
                    technique_id=key[2],
                    technique_name=key[3],
                    sub_technique_id=key[4],
                    sub_technique_name=key[5],
                    detection_ids=sorted(det_ids),
                    enabled_detection_count=enabled_count,
                )
            )

        return MitreCoverageResponse(
            total_mappings=len(mappings),
            covered_techniques_count=len(items),
            items=items,
        )
