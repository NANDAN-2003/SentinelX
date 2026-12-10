# SentinelX — Detection Authoring Guide

This guide explains how to write, document, validate, and version Splunk SPL detections in SentinelX.

---

## 1. Required Metadata

Every detection managed in SentinelX tracks:
- **Unique Detection ID:** Uppercase identifier (e.g., `SENTINELX-WIN-001`, `SENTINELX-LIN-001`)
- **Name & Description:** Clear summary of attacker behavior and detection goal
- **Platform & Category:** e.g., `Windows` / `Authentication`, `Linux` / `Credential Access`
- **SPL Query:** Safe, read-only Splunk search
- **Severity:** `low`, `medium`, `high`, or `critical`
- **MITRE ATT&CK Mapping:** Tactic and Technique IDs (matching `mitre/attack-mapping.csv`)
- **False-Positive Considerations:** Known benign triggers to document for triage analysts
- **Required Telemetry:** Expected index, source/sourcetype, and Event IDs
- **Known Limitations:** Field extraction dependencies, inline time bounds, or blind spots

---

## 2. SPL Authoring Conventions & Guardrails

1. **Read-Only Searches Only:** SentinelX blocks dangerous SPL commands (`| delete`, `| script`, `| run`, `| outputlookup`, `| outputcsv`, `| collect`, `| sendemail`, `| rest`, `| savedsearch`).
2. **Avoid Hardcoding `index=*` Where Possible:** Scoping to a specific index (e.g., `index=wineventlog`) improves search latency. SentinelX config validation warns when `index=*` is detected.
3. **Avoid Coupling Inline `earliest=` Inside New Rules:** Prefer passing time windows through Splunk scheduled alert settings or SentinelX search-job `earliest_time` / `latest_time` parameters so historical and regression tests can replay arbitrary windows cleanly.
4. **Normalize Output Fields:** Include `_time`, `host`, `target_user`, `source_ip`, `severity`, and `detection_name` in `| table ...` so incident ingestion and correlation can extract entities consistently.

---

## 3. Repository & Versioning Workflow

- Place `.spl` files under `detections/windows/` or `detections/linux/`.
- Add corresponding MITRE ATT&CK rows to `mitre/attack-mapping.csv` using the 9-column header:
  `detection_id,detection_name,platform,tactic_id,tactic_name,technique_id,technique_name,sub_technique_id,sub_technique_name`
- Sync into SQLite via CLI (`python -m app.cli sync-repo`) or UI (**Sync Repo (.spl & MITRE)**).
- Updating a detection through the API/UI automatically increments `version` and records an immutable snapshot in `detection_versions`.
