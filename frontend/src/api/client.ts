import type {
  AuditLog,
  CorrelationGroup,
  DashboardSummary,
  Detection,
  DetectionValidationResult,
  DetectionVersion,
  Incident,
  IncidentDetail,
  IncidentEvent,
  MitreCoverage,
  ResponseSimulation,
  SimulationRun,
  SimulationScenario,
  SplunkFiredAlert,
  SplunkHealth,
  SplunkIndexInfo,
  SplunkPreflight,
  SplunkSearchExecution,
  TestCase,
  TestRun,
  TimelineEntry,
  TokenResponse,
  User,
  ValidationSummary,
} from "../types/api";

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");
const TOKEN_STORAGE_KEY = "sentinelx_jwt";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function getStoredToken(): string | null {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!response.ok) {
    let detail = `Request failed with HTTP ${response.status}`;
    try {
      const payload = await response.json();
      if (typeof payload.detail === "string") {
        detail = payload.detail;
      } else if (payload.detail?.message) {
        detail = payload.detail.message;
      }
    } catch {
      // ignore non-JSON body
    }
    if (response.status === 401) {
      setStoredToken(null);
    }
    throw new ApiError(response.status, detail);
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    return (await response.json()) as T;
  }
  return (await response.text()) as unknown as T;
}

export const api = {
  login: (username: string, password: string) =>
    request<TokenResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<{ message: string; revoked: boolean }>("/api/v1/auth/logout", { method: "POST" }),
  me: () => request<User>("/api/v1/auth/me"),

  dashboardSummary: () => request<DashboardSummary>("/api/v1/dashboard/summary"),
  dashboardDemo: () => request<DashboardSummary>("/api/v1/dashboard/demo"),

  listDetections: (params?: URLSearchParams) =>
    request<Detection[]>(`/api/v1/detections${params ? `?${params.toString()}` : ""}`),
  createDetection: (payload: Record<string, unknown>) =>
    request<Detection>("/api/v1/detections", { method: "POST", body: JSON.stringify(payload) }),
  updateDetection: (id: string, payload: Record<string, unknown>) =>
    request<Detection>(`/api/v1/detections/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  importDetection: (format: "json" | "yaml", content: string, overwrite = false) =>
    request<Detection>("/api/v1/detections/import", {
      method: "POST",
      body: JSON.stringify({ format, content, overwrite }),
    }),
  syncRepo: () =>
    request<{ detections_imported: number; detections_skipped: number; mitre_rows_synced: number }>(
      "/api/v1/detections/sync-repo",
      { method: "POST" }
    ),
  enableDetection: (id: string) =>
    request<Detection>(`/api/v1/detections/${encodeURIComponent(id)}/enable`, { method: "POST" }),
  disableDetection: (id: string) =>
    request<Detection>(`/api/v1/detections/${encodeURIComponent(id)}/disable`, { method: "POST" }),
  validateDetection: (id: string) =>
    request<DetectionValidationResult>(`/api/v1/detections/${encodeURIComponent(id)}/validate`, {
      method: "POST",
    }),
  listDetectionVersions: (id: string) =>
    request<DetectionVersion[]>(`/api/v1/detections/${encodeURIComponent(id)}/versions`),
  exportDetection: (id: string) =>
    request<{ spl_filename: string; spl_content: string; metadata: Record<string, unknown> }>(
      `/api/v1/detections/${encodeURIComponent(id)}/export`
    ),
  runDetectionInSplunk: (id: string) =>
    request<SplunkSearchExecution>(`/api/v1/splunk/detections/${encodeURIComponent(id)}/run`, {
      method: "POST",
      body: JSON.stringify({ earliest_time: "-24h", latest_time: "now", max_results: 50 }),
    }),
  preflightDetectionInSplunk: (id: string, earliestTime = "-15m", latestTime = "now") =>
    request<SplunkPreflight>(
      `/api/v1/splunk/detections/${encodeURIComponent(id)}/preflight?earliest_time=${encodeURIComponent(earliestTime)}&latest_time=${encodeURIComponent(latestTime)}`
    ),

  listTestCases: () => request<TestCase[]>("/api/v1/validations/cases"),
  createTestCase: (payload: Record<string, unknown>) =>
    request<TestCase>("/api/v1/validations/cases", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  seedValidationDefaults: () =>
    request<{ created: number; skipped: number }>("/api/v1/validations/seed-defaults", {
      method: "POST",
    }),
  runTestCase: (testId: string) =>
    request<TestRun>(`/api/v1/validations/cases/${encodeURIComponent(testId)}/run`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  listTestRuns: () => request<TestRun[]>("/api/v1/validations/runs?limit=50"),
  validationSummary: () => request<ValidationSummary>("/api/v1/validations/summary"),
  getValidationReport: (runId: string) =>
    request<string>(`/api/v1/validations/runs/${encodeURIComponent(runId)}/report`),

  listSimulationScenarios: () => request<SimulationScenario[]>("/api/v1/simulations/scenarios"),
  seedSimulationDefaults: () =>
    request<{ created: number; skipped: number }>("/api/v1/simulations/seed-defaults", {
      method: "POST",
    }),
  runSimulation: (scenarioId: string, payload: Record<string, unknown>) =>
    request<SimulationRun>(`/api/v1/simulations/scenarios/${encodeURIComponent(scenarioId)}/run`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSimulationRuns: () => request<SimulationRun[]>("/api/v1/simulations/runs?limit=50"),

  listIncidents: () => request<Incident[]>("/api/v1/incidents"),
  getIncident: (id: string) => request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}`),
  createIncident: (payload: Record<string, unknown>) =>
    request<IncidentDetail>("/api/v1/incidents", { method: "POST", body: JSON.stringify(payload) }),
  createIncidentFromSplunkAlert: (payload: Record<string, unknown>) =>
    request<IncidentDetail>("/api/v1/incidents/from-splunk-alert", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  attachIncidentEvent: (id: string, payload: Record<string, unknown>) =>
    request<IncidentEvent>(`/api/v1/incidents/${encodeURIComponent(id)}/events`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateIncidentLinks: (id: string, payload: Record<string, unknown>) =>
    request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}/links`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  updateIncidentStatus: (id: string, status: string, decisionNote?: string) =>
    request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status, decision_note: decisionNote }),
    }),
  addIncidentNote: (id: string, noteType: string, content: string) =>
    request(`/api/v1/incidents/${encodeURIComponent(id)}/notes`, {
      method: "POST",
      body: JSON.stringify({ note_type: noteType, content }),
    }),
  addIncidentEvidence: (id: string, payload: Record<string, unknown>) =>
    request(`/api/v1/incidents/${encodeURIComponent(id)}/evidence`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getIncidentTimeline: (id: string, sortOrder: "asc" | "desc", entryType?: string) =>
    request<TimelineEntry[]>(
      `/api/v1/incidents/${encodeURIComponent(id)}/timeline?sort_order=${sortOrder}${
        entryType ? `&entry_type=${encodeURIComponent(entryType)}` : ""
      }`
    ),
  listCorrelations: () => request<CorrelationGroup[]>("/api/v1/correlations"),
  runCorrelations: (payload: Record<string, unknown>) =>
    request<CorrelationGroup[]>("/api/v1/correlations/run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listResponseActions: (incidentId?: string) =>
    request<ResponseSimulation[]>(
      `/api/v1/responses${incidentId ? `?incident_id=${encodeURIComponent(incidentId)}` : ""}`
    ),
  requestResponseAction: (payload: Record<string, unknown>) =>
    request<ResponseSimulation>("/api/v1/responses/request", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  approveResponseAction: (actionId: string, notes = "") =>
    request<ResponseSimulation>(`/api/v1/responses/${encodeURIComponent(actionId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ notes }),
    }),
  rejectResponseAction: (actionId: string, notes = "") =>
    request<ResponseSimulation>(`/api/v1/responses/${encodeURIComponent(actionId)}/reject`, {
      method: "POST",
      body: JSON.stringify({ notes }),
    }),
  executeResponseAction: (actionId: string) =>
    request<ResponseSimulation>(`/api/v1/responses/${encodeURIComponent(actionId)}/execute`, {
      method: "POST",
    }),

  mitreCoverage: () => request<MitreCoverage>("/api/v1/mitre/coverage"),
  syncMitre: () => request<{ rows_processed: number; rows_upserted: number }>("/api/v1/mitre/sync", { method: "POST" }),

  splunkHealth: () => request<SplunkHealth>("/api/v1/splunk/health"),
  splunkAlerts: () => request<{ count: number; alerts: SplunkFiredAlert[] }>("/api/v1/splunk/alerts"),
  splunkEvents: (params: URLSearchParams) =>
    request<SplunkSearchExecution>(`/api/v1/splunk/events?${params.toString()}`),
  splunkIndexes: () =>
    request<{ count: number; indexes: SplunkIndexInfo[] }>("/api/v1/splunk/indexes"),

  listAuditLogs: () => request<AuditLog[]>("/api/v1/audit-logs?limit=100"),
};
