"""Detection lifecycle, versioning, validation, import/export, and repo sync service."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional

import yaml
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.integrations.splunk.spl_guard import check_spl_safety
from app.models.detection import Detection, DetectionVersion
from app.repositories.detection_repo import DetectionRepository
from app.schemas.detection import (
    DetectionCreate,
    DetectionExportResponse,
    DetectionImportRequest,
    DetectionUpdate,
    DetectionValidationResult,
    RepoSyncResponse,
)
from app.services.audit_service import AuditService
from app.services.mitre_service import MitreService

# Known canonical metadata for pre-existing .spl files without overwriting them on disk
KNOWN_REPO_DETECTIONS: Dict[str, Dict[str, str]] = {
    "windows/failed-login-bruteforce.spl": {
        "detection_id": "SENTINELX-WIN-001",
        "name": "Windows Failed Login Brute Force",
        "description": (
            "Detects repeated failed Windows authentication attempts (Event ID 4625) "
            "against the same account and source IP within a rolling 5-minute window."
        ),
        "platform": "Windows",
        "category": "Authentication",
        "severity": "high",
        "mitre_tactic": "TA0006 - Credential Access",
        "mitre_technique": "T1110.001 - Password Guessing",
        "author": "SentinelX",
        "status": "enabled",
        "false_positive_considerations": (
            "Service accounts with expired credentials or users mistyping passwords repeatedly."
        ),
        "required_telemetry": "WinEventLog:Security (EventCode=4625)",
        "known_limitations": (
            "Uses index=* and earliest=-5m; relies on user and src_ip field extractions."
        ),
    },
    "windows/powershell-encoded-command.spl": {
        "detection_id": "SENTINELX-WIN-002",
        "name": "Windows PowerShell Encoded Command Execution",
        "description": (
            "Detects powershell.exe launched with -EncodedCommand or -enc flags "
            "via Sysmon Event ID 1 or Windows Security Event ID 4688."
        ),
        "platform": "Windows",
        "category": "Execution",
        "severity": "high",
        "mitre_tactic": "TA0002 - Execution",
        "mitre_technique": "T1059.001 - PowerShell",
        "author": "SentinelX",
        "status": "enabled",
        "false_positive_considerations": (
            "Legitimate enterprise management or deployment scripts passing base64 commands."
        ),
        "required_telemetry": "Sysmon Event ID 1 or WinEventLog:Security Event ID 4688",
        "known_limitations": (
            "Does not decode base64 payloads inline; requires process command-line auditing."
        ),
    },
    "linux/ssh-bruteforce.spl": {
        "detection_id": "SENTINELX-LIN-001",
        "name": "Linux SSH Failed Login Brute Force",
        "description": (
            "Detects 5 or more failed SSH authentication attempts against the same host, "
            "user, and source IP within a rolling 5-minute window."
        ),
        "platform": "Linux",
        "category": "Authentication",
        "severity": "high",
        "mitre_tactic": "TA0006 - Credential Access",
        "mitre_technique": "T1110.001 - Password Guessing",
        "author": "SentinelX",
        "status": "enabled",
        "false_positive_considerations": (
            "Automated monitoring/backup jobs or misconfigured SSH keys retrying rapidly."
        ),
        "required_telemetry": "/var/log/auth.log or linux_secure (sshd)",
        "known_limitations": (
            "Uses index=* and relies on sshd message format or CIM action/src_ip extraction."
        ),
    },
    "windows/account-created-and-added-admin.spl": {
        "detection_id": "SENTINELX-WIN-003",
        "name": "Windows Local Account Created or Privileged Group Modification",
        "description": (
            "Detects creation of local Windows user accounts (4720) or addition of members "
            "to local/global security-enabled groups (4732, 4728)."
        ),
        "platform": "Windows",
        "category": "Persistence",
        "severity": "high",
        "mitre_tactic": "TA0003 - Persistence",
        "mitre_technique": "T1136.001 - Local Account",
        "author": "SentinelX",
        "status": "enabled",
        "false_positive_considerations": (
            "Legitimate IT account provisioning or automated endpoint onboarding."
        ),
        "required_telemetry": "WinEventLog:Security (EventCode=4720, 4732, 4728)",
        "known_limitations": (
            "Flags all group membership additions; baseline against authorized IT admin accounts."
        ),
    },
    "windows/security-log-cleared.spl": {
        "detection_id": "SENTINELX-WIN-004",
        "name": "Windows Security or System Event Log Cleared",
        "description": (
            "Detects clearing of the Windows Security Event Log (Event ID 1102) or "
            "System Event Log (Event ID 104)."
        ),
        "platform": "Windows",
        "category": "Defense Evasion",
        "severity": "critical",
        "mitre_tactic": "TA0005 - Defense Evasion",
        "mitre_technique": "T1070.001 - Clear Windows Event Logs",
        "author": "SentinelX",
        "status": "enabled",
        "false_positive_considerations": (
            "Planned administrative log rotation or lab reset maintenance."
        ),
        "required_telemetry": "WinEventLog:Security (1102) or WinEventLog:System (104)",
        "known_limitations": (
            "Requires auditing of log-clear events and intact forwarder "
            "connectivity prior to clear."
        ),
    },
    "windows/scheduled-task-creation.spl": {
        "detection_id": "SENTINELX-WIN-005",
        "name": "Windows Suspicious Scheduled Task Creation",
        "description": (
            "Detects scheduled task registration (Event ID 4698) or schtasks.exe /create "
            "process execution via Sysmon Event ID 1 or Security Event ID 4688."
        ),
        "platform": "Windows",
        "category": "Persistence",
        "severity": "medium",
        "mitre_tactic": "TA0003 - Persistence",
        "mitre_technique": "T1053.005 - Scheduled Task",
        "author": "SentinelX",
        "status": "enabled",
        "false_positive_considerations": (
            "Software updaters, Windows maintenance tasks, and enterprise patch management."
        ),
        "required_telemetry": "WinEventLog:Security (4698/4688) or Sysmon Event ID 1",
        "known_limitations": (
            "Requires Task Scheduler object auditing or process command-line logging."
        ),
    },
    "windows/rdp-bruteforce-logon-type-10.spl": {
        "detection_id": "SENTINELX-WIN-006",
        "name": "Windows RDP Remote Interactive Failed Login Burst",
        "description": (
            "Detects 5 or more failed Remote Interactive (RDP Logon Type 10) authentication "
            "attempts against the same host, account, and source IP within 10 minutes."
        ),
        "platform": "Windows",
        "category": "Credential Access",
        "severity": "high",
        "mitre_tactic": "TA0006 - Credential Access",
        "mitre_technique": "T1110.001 - Password Guessing",
        "author": "SentinelX",
        "status": "enabled",
        "false_positive_considerations": (
            "Users mistyping passwords repeatedly over RDP or stale saved RDP client credentials."
        ),
        "required_telemetry": "WinEventLog:Security (EventCode=4625, LogonType=10)",
        "known_limitations": (
            "Relies on Logon_Type/LogonType field extraction in Splunk."
        ),
    },
    "linux/sudo-privilege-escalation-failures.spl": {
        "detection_id": "SENTINELX-LIN-002",
        "name": "Linux Repeated Sudo Authentication Failures",
        "description": (
            "Detects 3 or more failed sudo privilege-escalation authentication attempts "
            "by the same user on a host within 5 minutes."
        ),
        "platform": "Linux",
        "category": "Privilege Escalation",
        "severity": "high",
        "mitre_tactic": "TA0004 - Privilege Escalation",
        "mitre_technique": "T1548.003 - Sudo and Sudo Caching",
        "author": "SentinelX",
        "status": "enabled",
        "false_positive_considerations": (
            "Administrators mistyping sudo passwords during interactive maintenance."
        ),
        "required_telemetry": "/var/log/auth.log or linux_secure (sudo)",
        "known_limitations": (
            "Relies on standard PAM/sudo failure strings in Linux auth logs."
        ),
    },
}


def validate_detection_config(
    detection_id: str,
    spl_query: str,
    mitre_technique: str = "",
    required_telemetry: str = "",
    false_positive_considerations: str = "",
) -> DetectionValidationResult:
    """Validate detection syntax safety and metadata completeness."""
    stripped = spl_query.strip()
    errors: List[str] = check_spl_safety(stripped)
    warnings: List[str] = []

    if re.search(r"\bindex\s*=\s*\*", stripped, re.IGNORECASE):
        warnings.append("Query uses 'index=*'; scoping to a dedicated index improves performance.")

    if not mitre_technique.strip():
        warnings.append("MITRE ATT&CK technique is not specified.")
    if not required_telemetry.strip():
        warnings.append("Required telemetry source is not documented.")
    if not false_positive_considerations.strip():
        warnings.append("False-positive considerations are not documented.")

    return DetectionValidationResult(
        detection_id=detection_id,
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
    )


class DetectionService:
    """Orchestrates detection CRUD, versioning, validation, import/export, and repo sync."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.repo = DetectionRepository(db)
        self.mitre_service = MitreService(db)
        self.audit = AuditService(db)

    def list_detections(
        self,
        platform: Optional[str] = None,
        status_filter: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Detection]:
        return self.repo.list_filtered(
            platform=platform,
            status=status_filter,
            severity=severity,
            search=search,
        )

    def get_detection(self, detection_id: str) -> Detection:
        detection = self.repo.get_by_detection_id(detection_id)
        if detection is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection '{detection_id}' not found.",
            )
        return detection

    def create_detection(
        self,
        payload: DetectionCreate,
        actor_username: str,
        actor_role: str,
        source_file: Optional[str] = None,
    ) -> Detection:
        if self.repo.get_by_detection_id(payload.detection_id) is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Detection '{payload.detection_id}' already exists.",
            )

        validation = validate_detection_config(
            detection_id=payload.detection_id,
            spl_query=payload.spl_query,
            mitre_technique=payload.mitre_technique,
            required_telemetry=payload.required_telemetry,
            false_positive_considerations=payload.false_positive_considerations,
        )
        if not validation.valid:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "message": "Detection configuration failed safety validation.",
                    "errors": validation.errors,
                },
            )

        detection = Detection(
            detection_id=payload.detection_id,
            name=payload.name,
            description=payload.description,
            platform=payload.platform,
            category=payload.category,
            spl_query=payload.spl_query,
            severity=payload.severity,
            mitre_tactic=payload.mitre_tactic,
            mitre_technique=payload.mitre_technique,
            author=payload.author,
            version=1,
            status=payload.status,
            false_positive_considerations=payload.false_positive_considerations,
            required_telemetry=payload.required_telemetry,
            known_limitations=payload.known_limitations,
            source_file=source_file,
        )
        version_row = DetectionVersion(
            version=1,
            name=detection.name,
            description=detection.description,
            spl_query=detection.spl_query,
            severity=detection.severity,
            status=detection.status,
            change_summary=payload.change_summary,
            changed_by=actor_username,
        )
        created = self.repo.create_with_version(detection, version_row)
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="detection.create",
            resource_type="detection",
            resource_id=created.detection_id,
            details={"version": created.version, "status": created.status},
        )
        return created

    def update_detection(
        self,
        detection_id: str,
        payload: DetectionUpdate,
        actor_username: str,
        actor_role: str,
    ) -> Detection:
        detection = self.get_detection(detection_id)
        updates = payload.model_dump(exclude_unset=True, exclude={"change_summary"})
        if not updates:
            return detection

        new_spl = updates.get("spl_query", detection.spl_query)
        validation = validate_detection_config(
            detection_id=detection.detection_id,
            spl_query=new_spl,
            mitre_technique=updates.get("mitre_technique", detection.mitre_technique),
            required_telemetry=updates.get("required_telemetry", detection.required_telemetry),
            false_positive_considerations=updates.get(
                "false_positive_considerations", detection.false_positive_considerations
            ),
        )
        if not validation.valid:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "message": "Detection update failed safety validation.",
                    "errors": validation.errors,
                },
            )

        for field, value in updates.items():
            setattr(detection, field, value)

        detection.version += 1
        version_row = DetectionVersion(
            detection_pk=detection.id,
            version=detection.version,
            name=detection.name,
            description=detection.description,
            spl_query=detection.spl_query,
            severity=detection.severity,
            status=detection.status,
            change_summary=payload.change_summary,
            changed_by=actor_username,
        )
        updated = self.repo.save_update_with_version(detection, version_row)
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="detection.update",
            resource_type="detection",
            resource_id=updated.detection_id,
            details={"version": updated.version, "fields": sorted(updates.keys())},
        )
        return updated

    def set_status(
        self,
        detection_id: str,
        new_status: str,
        actor_username: str,
        actor_role: str,
    ) -> Detection:
        detection = self.get_detection(detection_id)
        if detection.status == new_status:
            return detection
        return self.update_detection(
            detection_id,
            DetectionUpdate(
                status=new_status,  # type: ignore[arg-type]
                change_summary=f"Status changed to {new_status}",
            ),
            actor_username=actor_username,
            actor_role=actor_role,
        )

    def get_versions(self, detection_id: str) -> List[DetectionVersion]:
        detection = self.get_detection(detection_id)
        return self.repo.list_versions(detection.id)

    def validate_detection(self, detection_id: str) -> DetectionValidationResult:
        detection = self.get_detection(detection_id)
        return validate_detection_config(
            detection_id=detection.detection_id,
            spl_query=detection.spl_query,
            mitre_technique=detection.mitre_technique,
            required_telemetry=detection.required_telemetry,
            false_positive_considerations=detection.false_positive_considerations,
        )

    def export_detection(self, detection_id: str) -> DetectionExportResponse:
        detection = self.get_detection(detection_id)
        safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", detection.detection_id.lower()).strip("-")
        return DetectionExportResponse(
            detection_id=detection.detection_id,
            version=detection.version,
            spl_filename=f"{safe_slug}.spl",
            spl_content=detection.spl_query,
            metadata={
                "detection_id": detection.detection_id,
                "name": detection.name,
                "description": detection.description,
                "platform": detection.platform,
                "category": detection.category,
                "severity": detection.severity,
                "mitre_tactic": detection.mitre_tactic,
                "mitre_technique": detection.mitre_technique,
                "author": detection.author,
                "version": detection.version,
                "status": detection.status,
                "false_positive_considerations": detection.false_positive_considerations,
                "required_telemetry": detection.required_telemetry,
                "known_limitations": detection.known_limitations,
                "spl_query": detection.spl_query,
            },
        )

    def import_detection(
        self,
        payload: DetectionImportRequest,
        actor_username: str,
        actor_role: str,
    ) -> Detection:
        try:
            if payload.format == "yaml":
                parsed = yaml.safe_load(payload.content)
            else:
                parsed = json.loads(payload.content)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Failed to parse {payload.format.upper()} import payload: {exc}",
            ) from exc

        if not isinstance(parsed, dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Imported detection payload must be an object/mapping.",
            )

        # Remove untrusted version overrides; versioning is managed by SentinelX
        parsed.pop("version", None)
        create_model = DetectionCreate.model_validate(parsed)

        existing = self.repo.get_by_detection_id(create_model.detection_id)
        if existing is not None:
            if not payload.overwrite:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"Detection '{create_model.detection_id}' already exists. "
                        "Pass overwrite=true to create a new version."
                    ),
                )
            update_data = create_model.model_dump(exclude={"detection_id"})
            update_data["change_summary"] = "Imported new version"
            return self.update_detection(
                create_model.detection_id,
                DetectionUpdate(**update_data),
                actor_username=actor_username,
                actor_role=actor_role,
            )

        return self.create_detection(
            create_model,
            actor_username=actor_username,
            actor_role=actor_role,
        )

    def sync_from_repository(
        self,
        detections_dir: Path,
        mitre_csv_path: Path,
        actor_username: str = "system",
        actor_role: str = "system",
    ) -> RepoSyncResponse:
        """Read-only sync of canonical .spl files and MITRE CSV into the database."""
        warnings: List[str] = []
        mitre_rows_synced = 0
        if mitre_csv_path.exists():
            mitre_res = self.mitre_service.sync_from_csv(
                mitre_csv_path, actor_username=actor_username, actor_role=actor_role
            )
            mitre_rows_synced = mitre_res.rows_upserted
        else:
            warnings.append(f"MITRE CSV not found at {mitre_csv_path}.")

        imported = 0
        skipped = 0
        if not detections_dir.exists():
            warnings.append(f"Detections directory not found at {detections_dir}.")
            return RepoSyncResponse(
                detections_imported=0,
                detections_skipped=0,
                mitre_rows_synced=mitre_rows_synced,
                warnings=warnings,
            )

        for spl_path in sorted(detections_dir.rglob("*.spl")):
            rel_posix = spl_path.relative_to(detections_dir).as_posix()
            spl_content = spl_path.read_text(encoding="utf-8-sig").strip()
            if not spl_content:
                warnings.append(f"Skipped empty SPL file: {rel_posix}")
                skipped += 1
                continue

            meta = KNOWN_REPO_DETECTIONS.get(rel_posix)
            if meta is None:
                # Derive non-destructive defaults for additional .spl files without sidecars
                platform = (
                    rel_posix.split("/", 1)[0].capitalize() if "/" in rel_posix else "General"
                )
                slug = re.sub(r"[^A-Z0-9]+", "-", spl_path.stem.upper()).strip("-")
                det_id = f"SENTINELX-{slug}"[:64]
                meta = {
                    "detection_id": det_id,
                    "name": spl_path.stem.replace("-", " ").title(),
                    "description": f"Imported from detections/{rel_posix}",
                    "platform": platform,
                    "category": "General",
                    "severity": "medium",
                    "mitre_tactic": "",
                    "mitre_technique": "",
                    "author": "SentinelX",
                    "status": "enabled",
                    "false_positive_considerations": "",
                    "required_telemetry": "",
                    "known_limitations": "",
                }

            if self.repo.get_by_detection_id(meta["detection_id"]) is not None:
                skipped += 1
                continue

            create_payload = DetectionCreate(
                **meta,  # type: ignore[arg-type]
                spl_query=spl_content,
                change_summary=f"Synced from detections/{rel_posix}",
            )
            self.create_detection(
                create_payload,
                actor_username=actor_username,
                actor_role=actor_role,
                source_file=f"detections/{rel_posix}",
            )
            imported += 1

        return RepoSyncResponse(
            detections_imported=imported,
            detections_skipped=skipped,
            mitre_rows_synced=mitre_rows_synced,
            warnings=warnings,
        )
