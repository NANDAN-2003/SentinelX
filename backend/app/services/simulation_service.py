"""Controlled Security Simulation service with strict safety gates."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.integrations.splunk.client import SplunkClient
from app.integrations.splunk.exceptions import SplunkError
from app.integrations.splunk.hec_client import SplunkHecClient
from app.models.simulation import SimulationRun, SimulationScenario
from app.repositories.detection_repo import DetectionRepository
from app.repositories.simulation_repo import SimulationRepository
from app.repositories.validation_repo import ValidationRepository
from app.schemas.simulation import SeedScenariosResponse, SimulationRunRequest
from app.schemas.validation import TestRunRequest
from app.services.audit_service import AuditService
from app.services.validation_service import ValidationService

DISALLOWED_TEST_ACCOUNTS = frozenset(
    {"administrator", "root", "system", "nt authority\\system", "krbtgt", "admin"}
)


class SimulationService:
    """Generates benign synthetic telemetry and runs controlled lab simulations safely."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.repo = SimulationRepository(db)
        self.detection_repo = DetectionRepository(db)
        self.validation_repo = ValidationRepository(db)
        self.audit = AuditService(db)

    def list_scenarios(
        self,
        platform: Optional[str] = None,
        category: Optional[str] = None,
    ) -> List[SimulationScenario]:
        return self.repo.list_scenarios(platform=platform, category=category)

    def get_scenario(self, scenario_id: str) -> SimulationScenario:
        scenario = self.repo.get_scenario_by_id(scenario_id)
        if scenario is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Simulation scenario '{scenario_id}' not found.",
            )
        return scenario

    def list_runs(
        self,
        scenario_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[SimulationRun]:
        return self.repo.list_runs(scenario_id=scenario_id, limit=limit)

    def get_run(self, run_id: str) -> SimulationRun:
        run = self.repo.get_run_by_run_id(run_id)
        if run is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Simulation run '{run_id}' not found.",
            )
        return run

    def run_simulation(
        self,
        scenario_id: str,
        request: SimulationRunRequest,
        hec_client: SplunkHecClient,
        splunk_client: SplunkClient,
        actor_username: str,
        actor_role: str,
    ) -> SimulationRun:
        scenario = self.get_scenario(scenario_id)
        if not scenario.is_active:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Simulation scenario '{scenario_id}' is inactive.",
            )

        if not request.confirm_execution:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Explicit confirm_execution=true is required to run a simulation.",
            )

        if request.test_account.strip().lower() in DISALLOWED_TEST_ACCOUNTS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Account '{request.test_account}' is privileged/disallowed. "
                    "Use a dedicated benign test account (e.g., SentinelX_Test)."
                ),
            )

        if (
            request.execution_mode == "splunk_hec"
            and scenario.requires_external_confirmation
            and not request.confirm_external_target
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Explicit confirm_external_target=true is required before shipping "
                    "synthetic telemetry to an external Splunk HEC endpoint."
                ),
            )

        count = request.event_count or scenario.default_event_count
        run_id = f"SIMRUN-{uuid.uuid4().hex[:12].upper()}"
        template: Dict[str, Any] = json.loads(scenario.event_template_json or "{}")
        now = datetime.now(timezone.utc)

        generated_events: List[Dict[str, Any]] = []
        for idx in range(count):
            event_ts = (now - timedelta(seconds=(count - idx) * 2)).isoformat()
            rendered = {
                **template,
                "_time": event_ts,
                "host": request.source_host,
                "user": request.test_account.lower(),
                "src_ip": request.source_ip,
                "sentinelx_simulated": True,
                "simulation_run_id": run_id,
                "scenario_id": scenario.scenario_id,
                "target_environment": request.target_environment,
                "sequence_number": idx + 1,
            }
            generated_events.append(rendered)

        run_status = "COMPLETED"
        notes = request.notes

        if request.execution_mode == "splunk_hec":
            try:
                hec_client.send_synthetic_events(generated_events)
            except SplunkError as exc:
                run_status = "SPLUNK_HEC_UNREACHABLE"
                notes = f"{notes} | HEC delivery error: {exc}".strip(" |")

        linked_validation_run_id: Optional[str] = None
        if (
            request.run_linked_validation
            and run_status == "COMPLETED"
            and scenario.linked_test_id
            and self.validation_repo.get_case_by_test_id(scenario.linked_test_id) is not None
        ):
            val_run = ValidationService(self.db).execute_test_case(
                test_id=scenario.linked_test_id,
                request=TestRunRequest(),
                client=splunk_client,
                actor_username=actor_username,
                actor_role=actor_role,
            )
            linked_validation_run_id = val_run.run_id

        sim_run = SimulationRun(
            run_id=run_id,
            scenario_pk=scenario.id,
            scenario_id=scenario.scenario_id,
            execution_mode=request.execution_mode,
            target_environment=request.target_environment,
            is_simulated=True,
            confirmation_acknowledged=True,
            external_target_confirmed=request.confirm_external_target,
            event_count=len(generated_events),
            status=run_status,
            generated_events_json=json.dumps(generated_events),
            linked_detection_id=scenario.linked_detection_id,
            linked_test_id=scenario.linked_test_id,
            linked_validation_run_id=linked_validation_run_id,
            notes=notes,
            executed_by=actor_username,
            executed_at=now,
        )
        saved = self.repo.create_run(sim_run)
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="simulation.run.execute",
            resource_type="simulation_run",
            resource_id=saved.run_id,
            outcome="success" if saved.status == "COMPLETED" else "failure",
            details={
                "scenario_id": saved.scenario_id,
                "execution_mode": saved.execution_mode,
                "event_count": saved.event_count,
                "is_simulated": True,
                "linked_validation_run_id": saved.linked_validation_run_id,
            },
        )
        return saved

    def seed_default_scenarios(
        self, actor_username: str, actor_role: str
    ) -> SeedScenariosResponse:
        """Seed pre-approved benign simulation scenarios covering Windows, Sysmon, and Linux."""
        has_win001 = self.detection_repo.get_by_detection_id("SENTINELX-WIN-001") is not None
        has_win002 = self.detection_repo.get_by_detection_id("SENTINELX-WIN-002") is not None
        has_lin001 = self.detection_repo.get_by_detection_id("SENTINELX-LIN-001") is not None
        has_pos_test = self.validation_repo.get_case_by_test_id("TEST-WIN-001-POS") is not None
        has_neg_test = self.validation_repo.get_case_by_test_id("TEST-WIN-001-NEG") is not None

        definitions = [
            {
                "scenario_id": "SIM-WIN-4625",
                "name": "Windows Failed Login Brute Force (Test Account)",
                "category": "failed_auth",
                "platform": "Windows",
                "description": (
                    "Generates 3 controlled failed authentication events (EventCode=4625) "
                    "for a benign dedicated test account within a 5-minute window."
                ),
                "safety_notes": (
                    "Synthetic/lab-only against SentinelX_Test; never targets privileged accounts."
                ),
                "harmless_command_preview": (
                    "runas /user:SentinelX_Test \"cmd /c exit\" (controlled wrong password x3)"
                ),
                "mitre_technique": "T1110.001 - Password Guessing",
                "linked_detection_id": "SENTINELX-WIN-001" if has_win001 else None,
                "linked_test_id": "TEST-WIN-001-POS" if has_pos_test else None,
                "event_template_json": json.dumps(
                    {
                        "source": "WinEventLog:Security",
                        "sourcetype": "WinEventLog:Security",
                        "EventCode": 4625,
                        "Logon_Type": 2,
                        "Status": "0xC000006A",
                        "Message": "An account failed to log on (SentinelX controlled simulation).",
                    }
                ),
                "default_event_count": 3,
                "requires_external_confirmation": True,
            },
            {
                "scenario_id": "SIM-WIN-4625-NEG",
                "name": "Windows Below-Threshold Failed Login (Negative Test)",
                "category": "regression",
                "platform": "Windows",
                "description": (
                    "Generates 2 failed authentication events (below the threshold of 3) "
                    "for regression and false-positive testing."
                ),
                "safety_notes": "Harmless 2-event replay; expects zero brute-force alerts.",
                "harmless_command_preview": (
                    "runas /user:SentinelX_Test \"cmd /c exit\" (controlled wrong password x2)"
                ),
                "mitre_technique": "T1110.001 - Password Guessing",
                "linked_detection_id": "SENTINELX-WIN-001" if has_win001 else None,
                "linked_test_id": "TEST-WIN-001-NEG" if has_neg_test else None,
                "event_template_json": json.dumps(
                    {
                        "source": "WinEventLog:Security",
                        "sourcetype": "WinEventLog:Security",
                        "EventCode": 4625,
                        "Logon_Type": 2,
                        "Status": "0xC000006A",
                        "Message": "Below-threshold failed logon simulation.",
                    }
                ),
                "default_event_count": 2,
                "requires_external_confirmation": True,
            },
            {
                "scenario_id": "SIM-WIN-SYSMON-001",
                "name": "Sysmon Benign Process Creation (whoami / hostname)",
                "category": "sysmon",
                "platform": "Windows",
                "description": (
                    "Synthetic Sysmon Event ID 1 process creation telemetry for benign "
                    "reconnaissance utilities (whoami.exe)."
                ),
                "safety_notes": "Harmless read-only identity command pattern.",
                "harmless_command_preview": "whoami.exe",
                "mitre_technique": "T1033 - System Owner/User Discovery",
                "linked_detection_id": None,
                "linked_test_id": None,
                "event_template_json": json.dumps(
                    {
                        "source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
                        "sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
                        "EventCode": 1,
                        "Image": "C:\\Windows\\System32\\whoami.exe",
                        "CommandLine": "whoami.exe",
                        "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                    }
                ),
                "default_event_count": 1,
                "requires_external_confirmation": True,
            },
            {
                "scenario_id": "SIM-WIN-PS-001",
                "name": "Benign PowerShell EncodedCommand Telemetry",
                "category": "benign_powershell",
                "platform": "Windows",
                "description": (
                    "Synthetic telemetry simulating PowerShell launched with an encoded "
                    "benign echo statement."
                ),
                "safety_notes": (
                    "Decoded payload is strictly benign: Write-Output 'SentinelX Benign Test'."
                ),
                "harmless_command_preview": (
                    "powershell.exe -NoProfile -EncodedCommand "
                    "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMAZQBuAHQAaQBuAGUAbABYACIA"
                ),
                "mitre_technique": "T1059.001 - PowerShell",
                "linked_detection_id": "SENTINELX-WIN-002" if has_win002 else None,
                "linked_test_id": None,
                "event_template_json": json.dumps(
                    {
                        "source": "WinEventLog:Microsoft-Windows-PowerShell/Operational",
                        "sourcetype": "WinEventLog:PowerShell",
                        "EventCode": 4104,
                        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "CommandLine": (
                            "powershell.exe -NoProfile -EncodedCommand "
                            "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMAZQBuAHQAaQBuAGUAbABYACIA"
                        ),
                    }
                ),
                "default_event_count": 1,
                "requires_external_confirmation": True,
            },
            {
                "scenario_id": "SIM-WIN-CMD-001",
                "name": "Harmless Suspicious Command-Line Pattern",
                "category": "suspicious_cmdline",
                "platform": "Windows",
                "description": (
                    "Synthetic command-line telemetry containing benign marker flags "
                    "to test command-line parser detections without executing malware."
                ),
                "safety_notes": "Harmless echo marker; no network calls or file drops.",
                "harmless_command_preview": "cmd.exe /c echo SentinelX-Safe-Cmdline-Test",
                "mitre_technique": "T1059.003 - Windows Command Shell",
                "linked_detection_id": None,
                "linked_test_id": None,
                "event_template_json": json.dumps(
                    {
                        "source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
                        "sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
                        "EventCode": 1,
                        "Image": "C:\\Windows\\System32\\cmd.exe",
                        "CommandLine": "cmd.exe /c echo SentinelX-Safe-Cmdline-Test",
                    }
                ),
                "default_event_count": 1,
                "requires_external_confirmation": True,
            },
            {
                "scenario_id": "SIM-LIN-SSH-001",
                "name": "Linux SSH Failed Authentication Replay",
                "category": "linux_auth",
                "platform": "Linux",
                "description": (
                    "Synthetic Linux auth.log / sshd failed password events for a test user."
                ),
                "safety_notes": "Synthetic log replay only; never attacks live SSH services.",
                "harmless_command_preview": (
                    "Synthetic syslog: sshd Failed password for invalid user sentinelx_test"
                ),
                "mitre_technique": "T1110.001 - Password Guessing",
                "linked_detection_id": "SENTINELX-LIN-001" if has_lin001 else None,
                "linked_test_id": None,
                "event_template_json": json.dumps(
                    {
                        "source": "/var/log/auth.log",
                        "sourcetype": "linux_secure",
                        "process": "sshd",
                        "action": "failure",
                        "message": (
                            "Failed password for invalid user sentinelx_test "
                            "port 55220 ssh2"
                        ),
                    }
                ),
                "default_event_count": 5,
                "requires_external_confirmation": True,
            },
        ]

        created = 0
        skipped = 0
        for item in definitions:
            if self.repo.get_scenario_by_id(str(item["scenario_id"])) is not None:
                skipped += 1
                continue
            self.repo.create_scenario(SimulationScenario(**item))
            created += 1

        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="simulation.scenarios.seed",
            resource_type="simulation_scenario",
            resource_id="defaults",
            details={"created": created, "skipped": skipped},
        )
        return SeedScenariosResponse(created=created, skipped=skipped)
