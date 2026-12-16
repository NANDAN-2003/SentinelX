"""Explainable Incident Correlation Engine."""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Set, Tuple

from sqlalchemy.orm import Session

from app.models.incident import CorrelationGroup, Incident
from app.repositories.incident_repo import IncidentRepository
from app.schemas.incident import CorrelationRunRequest
from app.services.audit_service import AuditService


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _incident_entity_sets(incident: Incident) -> Dict[str, Set[str]]:
    entities: Dict[str, Set[str]] = {
        "host": set(),
        "user": set(),
        "source_ip": set(),
        "process": set(),
        "detection_id": set(),
    }
    if incident.host.strip():
        entities["host"].add(incident.host.strip().lower())
    if incident.user.strip():
        entities["user"].add(incident.user.strip().lower())
    if incident.source_ip.strip():
        entities["source_ip"].add(incident.source_ip.strip().lower())

    for det_id in json.loads(incident.linked_detection_ids_json or "[]"):
        if str(det_id).strip():
            entities["detection_id"].add(str(det_id).strip().upper())

    for ev in incident.events:
        if ev.host.strip():
            entities["host"].add(ev.host.strip().lower())
        if ev.user.strip():
            entities["user"].add(ev.user.strip().lower())
        if ev.source_ip.strip():
            entities["source_ip"].add(ev.source_ip.strip().lower())
        if ev.process.strip():
            entities["process"].add(ev.process.strip().lower())
        if ev.detection_id and ev.detection_id.strip():
            entities["detection_id"].add(ev.detection_id.strip().upper())

    return entities


def _incident_anchor_time(incident: Incident) -> datetime:
    tel_times = [
        _ensure_utc(ev.telemetry_timestamp)
        for ev in incident.events
        if ev.telemetry_timestamp is not None
    ]
    if tel_times:
        return min(tel_times)
    return _ensure_utc(incident.created_at)


class CorrelationService:
    """Identifies explainable correlations across incidents without arbitrary IP-only leaps."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.repo = IncidentRepository(db)
        self.audit = AuditService(db)

    def list_groups(self, limit: int = 100) -> List[CorrelationGroup]:
        return self.repo.list_correlation_groups(limit=limit)

    def run_correlation(
        self,
        request: CorrelationRunRequest,
        actor_username: str,
        actor_role: str,
    ) -> List[CorrelationGroup]:
        incidents = self.repo.list_all_with_events()
        if len(incidents) < 2:
            return []

        entity_map = {inc.incident_id: _incident_entity_sets(inc) for inc in incidents}
        anchor_map = {inc.incident_id: _incident_anchor_time(inc) for inc in incidents}
        window = timedelta(minutes=request.time_window_minutes)

        # Pairwise explainable edge evaluation
        adj: Dict[str, Set[str]] = defaultdict(set)
        pair_matches: List[Tuple[str, str, Dict[str, List[str]]]] = []

        for i in range(len(incidents)):
            for j in range(i + 1, len(incidents)):
                inc_a = incidents[i]
                inc_b = incidents[j]
                if abs(anchor_map[inc_a.incident_id] - anchor_map[inc_b.incident_id]) > window:
                    continue

                shared: Dict[str, List[str]] = {}
                for field in request.fields:
                    overlap = sorted(
                        entity_map[inc_a.incident_id][field]
                        & entity_map[inc_b.incident_id][field]
                    )
                    if overlap:
                        shared[field] = overlap

                if len(shared) < request.min_shared_fields:
                    continue

                # Critical SOC guardrail: never treat shared IP alone as proof of maliciousness
                if list(shared.keys()) == ["source_ip"] and not request.allow_ip_only_correlation:
                    continue

                adj[inc_a.incident_id].add(inc_b.incident_id)
                adj[inc_b.incident_id].add(inc_a.incident_id)
                pair_matches.append((inc_a.incident_id, inc_b.incident_id, shared))

        # Connected components of correlated incidents
        existing_groups = self.repo.list_correlation_groups(limit=500)
        existing_keys = {
            (
                tuple(sorted(json.loads(g.incident_ids_json or "[]"))),
                tuple(sorted(json.loads(g.matched_fields_json or "[]"))),
                g.time_window_minutes,
            ): g
            for g in existing_groups
        }

        visited: Set[str] = set()
        result_groups: List[CorrelationGroup] = []

        for inc in incidents:
            start_id = inc.incident_id
            if start_id in visited or start_id not in adj:
                continue

            stack = [start_id]
            component: List[str] = []
            while stack:
                curr = stack.pop()
                if curr in visited:
                    continue
                visited.add(curr)
                component.append(curr)
                for nxt in adj[curr]:
                    if nxt not in visited:
                        stack.append(nxt)

            component.sort()
            component_set = set(component)
            matched_entities: Dict[str, Set[str]] = defaultdict(set)
            for id_a, id_b, shared in pair_matches:
                if id_a in component_set and id_b in component_set:
                    for field, vals in shared.items():
                        matched_entities[field].update(vals)

            matched_fields = sorted(matched_entities.keys())
            dedup_key = (tuple(component), tuple(matched_fields), request.time_window_minutes)
            if dedup_key in existing_keys:
                result_groups.append(existing_keys[dedup_key])
                continue

            entities_out = {k: sorted(v) for k, v in sorted(matched_entities.items())}

            rules_applied = [
                f"time_window<={request.time_window_minutes}m",
                f"min_shared_fields>={request.min_shared_fields}",
                "ip_only_guardrail="
                + ("informational_only" if request.allow_ip_only_correlation else "blocked"),
            ]

            ip_only = matched_fields == ["source_ip"]
            if ip_only:
                confidence = "low"
                explanation = (
                    f"Grouped {len(component)} incidents sharing "
                    f"source_ip={entities_out['source_ip']} "
                    f"within {request.time_window_minutes}m. Note: Shared source IP alone is "
                    "insufficient proof of malicious activity; additional host, user, or process "
                    "evidence is required."
                )
            elif len(matched_fields) >= 3:
                confidence = "high"
                explanation = (
                    f"Grouped {len(component)} incidents sharing {len(matched_fields)} fields "
                    f"({', '.join(matched_fields)}) within {request.time_window_minutes}m: "
                    f"{json.dumps(entities_out)}."
                )
            else:
                confidence = "medium"
                explanation = (
                    f"Grouped {len(component)} incidents based on matching "
                    f"{', '.join(matched_fields)} within {request.time_window_minutes}m: "
                    f"{json.dumps(entities_out)}."
                )

            group = CorrelationGroup(
                correlation_id=f"CORR-{uuid.uuid4().hex[:10].upper()}",
                title=f"Correlated Incidents ({', '.join(matched_fields)})",
                matched_fields_json=json.dumps(matched_fields),
                matched_entities_json=json.dumps(entities_out),
                rules_applied_json=json.dumps(rules_applied),
                incident_ids_json=json.dumps(component),
                time_window_minutes=request.time_window_minutes,
                confidence=confidence,
                explanation=explanation,
                created_by=actor_username,
            )
            saved_group = self.repo.create_correlation_group(group)
            existing_keys[dedup_key] = saved_group
            result_groups.append(saved_group)

        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="correlation.run",
            resource_type="correlation_group",
            resource_id="batch",
            details={
                "groups_returned": len(result_groups),
                "time_window_minutes": request.time_window_minutes,
                "min_shared_fields": request.min_shared_fields,
            },
        )
        return result_groups
