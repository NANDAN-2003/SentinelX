export interface User {
  id: number;
  username: string;
  email: string;
  role: "admin" | "detection_engineer" | "analyst" | "viewer";
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in_minutes: number;
}

export interface Detection {
  id: number;
  detection_id: string;
  name: string;
  description: string;
  platform: string;
  category: string;
  spl_query: string;
  severity: "low" | "medium" | "high" | "critical";
  mitre_tactic: string;
  mitre_technique: string;
  author: string;
  version: number;
  status: "draft" | "enabled" | "disabled" | "deprecated";
  false_positive_considerations: string;
  required_telemetry: string;
  known_limitations: string;
  source_file: string | null;
  created_at: string;
  updated_at: string;
}

export interface DetectionVersion {
  id: number;
  version: number;
  name: string;
  description: string;
  spl_query: string;
  severity: string;
  status: string;
  change_summary: string;
  changed_by: string;
  created_at: string;
}

export interface DetectionValidationResult {
  detection_id: string;
  valid: boolean;
  errors: string[];
  warnings: string[];
}

export interface SplunkHealth {
  status: string;
  configured: boolean;
  base_url: string;
  verify_tls: boolean;
  default_index: string;
  splunk_version: string | null;
  server_name: string | null;
  index_accessible: boolean | null;
  latency_ms: number | null;
  message: string;
}

export interface SplunkFiredAlert {
  alert_name: string;
  triggered_time: string | null;
  severity: string | number | null;
  triggered_alerts: number | null;
  savedsearch_name: string | null;
  sid: string | null;
}

export interface SplunkSearchExecution {
  detection_id: string | null;
  sid: string;
  result_count: number;
  scan_count: number;
  event_count: number;
  run_duration_seconds: number;
  results: Record<string, unknown>[];
  warnings?: string[];
}

export interface SplunkPreflightCheckItem {
  name: string;
  status: "pass" | "warn" | "fail";
  detail: string;
}

export interface SplunkPreflight {
  detection_id: string;
  status: "ready" | "warnings" | "not_ready" | "splunk_unreachable";
  splunk_connected: boolean;
  telemetry_present: boolean;
  event_count: number;
  inline_earliest: string | null;
  checks: SplunkPreflightCheckItem[];
  warnings: string[];
  recommendations: string[];
}

export interface SplunkIndexInfo {
  name: string;
  total_event_count: number;
  disabled: boolean;
}

export interface TestCase {
  id: number;
  test_id: string;
  detection_id: string;
  test_type: string;
  scenario_description: string;
  prerequisites: string;
  prerequisite_spl: string | null;
  min_prerequisite_events: number;
  expected_behavior: string;
  expected_alert_outcome: string;
  min_matches: number;
  max_matches: number | null;
  expected_severity: string | null;
  expected_fields: string[];
  earliest_time: string;
  latest_time: string;
  is_active: boolean;
}

export interface TestRun {
  id: number;
  run_id: string;
  test_id: string;
  detection_id: string;
  detection_version: number;
  test_type: string;
  expected_alert_outcome: string;
  observed_alert_outcome: string;
  status: "PASS" | "FAIL" | "DATA_UNAVAILABLE" | "SPLUNK_UNREACHABLE" | "EXECUTION_ERROR";
  actual_behavior: string;
  failure_reason: string | null;
  evidence: Record<string, unknown>;
  matched_count: number;
  duration_ms: number;
  detection_latency_seconds: number | null;
  splunk_sid: string | null;
  executed_by: string;
  executed_at: string;
}

export interface ValidationSummary {
  total_test_cases: number;
  total_runs: number;
  pass_count: number;
  fail_count: number;
  data_unavailable_count: number;
  splunk_unreachable_count: number;
  execution_error_count: number;
  pass_rate_percent: number;
}

export interface SimulationScenario {
  id: number;
  scenario_id: string;
  name: string;
  category: string;
  platform: string;
  description: string;
  safety_notes: string;
  harmless_command_preview: string;
  mitre_technique: string;
  linked_detection_id: string | null;
  linked_test_id: string | null;
  default_event_count: number;
  requires_external_confirmation: boolean;
}

export interface SimulationRun {
  id: number;
  run_id: string;
  scenario_id: string;
  execution_mode: string;
  target_environment: string;
  is_simulated: boolean;
  event_count: number;
  status: string;
  generated_events: Record<string, unknown>[];
  linked_detection_id: string | null;
  linked_test_id: string | null;
  linked_validation_run_id: string | null;
  notes: string;
  executed_by: string;
  executed_at: string;
}

export interface IncidentEvent {
  id: number;
  event_source: string;
  host: string;
  user: string;
  source_ip: string;
  process: string;
  detection_id: string | null;
  severity: string;
  evidence_reference: string;
  telemetry_timestamp: string | null;
  ingestion_timestamp: string | null;
  recorded_at: string;
}

export interface IncidentNote {
  id: number;
  author_username: string;
  note_type: string;
  content: string;
  created_at: string;
}

export interface IncidentEvidence {
  id: number;
  title: string;
  evidence_type: string;
  reference_value: string;
  summary: string;
  is_simulated: boolean;
  added_by: string;
  created_at: string;
}

export interface Incident {
  id: number;
  incident_id: string;
  title: string;
  severity: string;
  status: "new" | "investigating" | "contained" | "resolved" | "closed";
  source_alert: string;
  host: string;
  user: string;
  source_ip: string;
  mitre_mappings: string[];
  linked_detection_ids: string[];
  linked_test_run_ids: string[];
  resolution_details: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends Incident {
  events: IncidentEvent[];
  notes: IncidentNote[];
  evidence_items: IncidentEvidence[];
}

export interface TimelineEntry {
  entry_type: "telemetry_event" | "incident_created" | "note" | "evidence";
  sort_timestamp: string;
  timestamp_source: "telemetry" | "ingestion" | "incident";
  telemetry_timestamp: string | null;
  ingestion_timestamp: string | null;
  incident_timestamp: string;
  event_source: string;
  host: string;
  user: string;
  process: string;
  detection_id: string | null;
  severity: string;
  evidence_reference: string;
  summary: string;
}

export interface CorrelationGroup {
  correlation_id: string;
  title: string;
  matched_fields: string[];
  matched_entities: Record<string, string[]>;
  rules_applied: string[];
  incident_ids: string[];
  time_window_minutes: number;
  confidence: string;
  explanation: string;
  created_by: string;
  created_at: string;
}

export interface ResponseSimulation {
  id: number;
  action_id: string;
  incident_id: string;
  action_type: string;
  target_identifier: string;
  requesting_analyst: string;
  approval_status: "pending_approval" | "approved" | "rejected";
  approved_by: string | null;
  approval_notes: string;
  execution_status: "not_executed" | "simulated_executed" | "blocked";
  is_simulated: boolean;
  reason: string;
  simulated_outcome_message: string;
  audit_record_ref: string;
  requested_at: string;
  approved_at: string | null;
  executed_at: string | null;
}

export interface MitreTechniqueCoverage {
  tactic_id: string;
  tactic_name: string;
  technique_id: string;
  technique_name: string;
  sub_technique_id: string;
  sub_technique_name: string;
  detection_ids: string[];
  enabled_detection_count: number;
}

export interface MitreCoverage {
  total_mappings: number;
  covered_techniques_count: number;
  items: MitreTechniqueCoverage[];
}

export interface AuditLog {
  id: number;
  actor_username: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  details_json: string;
  created_at: string;
}

export interface DashboardSummary {
  is_demo_mode: boolean;
  total_detections: number;
  enabled_detections: number;
  disabled_detections: number;
  validation_summary: ValidationSummary;
  validation_fail_rate_percent: number;
  open_incidents: number;
  total_incidents: number;
  incident_severity_distribution: Record<string, number>;
  mitre_covered_techniques_count: number;
  pending_response_approvals: number;
  splunk_health: SplunkHealth;
  splunk_alerts_available: boolean;
  recent_alerts: SplunkFiredAlert[];
  recent_validation_runs: TestRun[];
  recent_simulation_runs: SimulationRun[];
  recent_incidents: Incident[];
  activity_over_time: {
    date: string;
    validation_runs: number;
    incidents_opened: number;
    simulations_run: number;
  }[];
}
