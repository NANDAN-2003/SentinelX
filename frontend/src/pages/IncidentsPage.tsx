import React, { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import { EmptyState, ErrorAlert, LoadingState } from "../components/StateViews";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type {
  CorrelationGroup,
  Incident,
  IncidentDetail,
  ResponseSimulation,
  TimelineEntry,
} from "../types/api";

export const IncidentsPage: React.FC = () => {
  const { user } = useAuth();
  const canMutate = user?.role !== "viewer";
  const isAdmin = user?.role === "admin";

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [timeline, setTimeline] = useState<TimelineEntry[]>([]);
  const [responses, setResponses] = useState<ResponseSimulation[]>([]);
  const [correlations, setCorrelations] = useState<CorrelationGroup[]>([]);
  const [sortOrder, setSortOrder] = useState<"asc" | "desc">("asc");
  const [entryFilter, setEntryFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [newTitle, setNewTitle] = useState("");
  const [newSeverity, setNewSeverity] = useState("high");
  const [newHost, setNewHost] = useState("");
  const [newUser, setNewUser] = useState("");
  const [newIp, setNewIp] = useState("");

  const [noteText, setNoteText] = useState("");
  const [evTitle, setEvTitle] = useState("");
  const [evType, setEvType] = useState("log_excerpt");
  const [evRef, setEvRef] = useState("");
  const [evSim, setEvSim] = useState(false);

  const [evtSource, setEvtSource] = useState("WinEventLog:Security");
  const [evtProcess, setEvtProcess] = useState("");
  const [evtDetectionId, setEvtDetectionId] = useState("");
  const [evtTelemetryTs, setEvtTelemetryTs] = useState("");

  const [linkDetectionId, setLinkDetectionId] = useState("");
  const [linkTestRunId, setLinkTestRunId] = useState("");

  const [respActionType, setRespActionType] = useState("simulated_account_lock");
  const [respTarget, setRespTarget] = useState("");
  const [respReason, setRespReason] = useState("");

  const loadList = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [incList, corrList] = await Promise.all([api.listIncidents(), api.listCorrelations()]);
      setIncidents(incList);
      setCorrelations(corrList);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load incidents.");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadDetail = useCallback(
    async (incidentId: string) => {
      setError(null);
      try {
        const [detail, tl, respList] = await Promise.all([
          api.getIncident(incidentId),
          api.getIncidentTimeline(incidentId, sortOrder, entryFilter || undefined),
          api.listResponseActions(incidentId),
        ]);
        setSelected(detail);
        setTimeline(tl);
        setResponses(respList);
        setRespTarget(detail.user || detail.host || detail.source_ip || "target");
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Failed to load incident details.");
      }
    },
    [entryFilter, sortOrder]
  );

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (selected) {
      void loadDetail(selected.incident_id);
    }
  }, [sortOrder, entryFilter]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const created = await api.createIncident({
        title: newTitle,
        severity: newSeverity,
        host: newHost,
        user: newUser,
        source_ip: newIp,
      });
      setNewTitle("");
      setNewHost("");
      setNewUser("");
      setNewIp("");
      await loadList();
      await loadDetail(created.incident_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create incident.");
    }
  };

  const handleStatusChange = async (newStatus: string) => {
    if (!selected) return;
    setError(null);
    try {
      await api.updateIncidentStatus(selected.incident_id, newStatus);
      await loadList();
      await loadDetail(selected.incident_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Status update failed.");
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !noteText.trim()) return;
    setError(null);
    try {
      await api.addIncidentNote(selected.incident_id, "investigation", noteText.trim());
      setNoteText("");
      await loadDetail(selected.incident_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to add note.");
    }
  };

  const handleAddEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !evTitle.trim() || !evRef.trim()) return;
    setError(null);
    try {
      await api.addIncidentEvidence(selected.incident_id, {
        title: evTitle.trim(),
        evidence_type: evType,
        reference_value: evRef.trim(),
        is_simulated: evSim,
      });
      setEvTitle("");
      setEvRef("");
      setEvSim(false);
      await loadDetail(selected.incident_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to attach evidence.");
    }
  };

  const handleAttachEvent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !evtSource.trim()) return;
    setError(null);
    try {
      await api.attachIncidentEvent(selected.incident_id, {
        event_source: evtSource.trim(),
        process: evtProcess.trim(),
        detection_id: evtDetectionId.trim() || null,
        telemetry_timestamp: evtTelemetryTs.trim() || null,
      });
      setEvtProcess("");
      setEvtDetectionId("");
      setEvtTelemetryTs("");
      await loadDetail(selected.incident_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to attach event.");
    }
  };

  const handleAddLinks = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setError(null);
    try {
      await api.updateIncidentLinks(selected.incident_id, {
        detection_ids: linkDetectionId.trim() ? [linkDetectionId.trim().toUpperCase()] : [],
        test_run_ids: linkTestRunId.trim() ? [linkTestRunId.trim().toUpperCase()] : [],
      });
      setLinkDetectionId("");
      setLinkTestRunId("");
      await loadDetail(selected.incident_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to link detection/test run.");
    }
  };

  const handleRequestResponse = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setError(null);
    try {
      await api.requestResponseAction({
        incident_id: selected.incident_id,
        action_type: respActionType,
        target_identifier: respTarget,
        reason: respReason,
      });
      setRespReason("");
      await loadDetail(selected.incident_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to request response simulation.");
    }
  };

  const handleResponseAction = async (
    actionId: string,
    op: "approve" | "reject" | "execute"
  ) => {
    if (!selected) return;
    setError(null);
    try {
      if (op === "approve") await api.approveResponseAction(actionId);
      else if (op === "reject") await api.rejectResponseAction(actionId);
      else await api.executeResponseAction(actionId);
      await loadDetail(selected.incident_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : `Response ${op} failed.`);
    }
  };

  const handleRunCorrelation = async () => {
    setError(null);
    try {
      await api.runCorrelations({
        fields: ["host", "user", "source_ip", "detection_id"],
        time_window_minutes: 60,
        min_shared_fields: 2,
        allow_ip_only_correlation: false,
      });
      await loadList();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Correlation run failed.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Incident Investigation & Response Simulation</h1>
          <p className="page-subtitle">
            Manage incidents, 3-layer chronological timelines, explainable correlation, and simulated containment
          </p>
        </div>
        {canMutate && (
          <button type="button" className="btn btn-primary" onClick={() => void handleRunCorrelation()}>
            Run Explainable Correlation
          </button>
        )}
      </div>

      {error && <ErrorAlert message={error} />}

      {canMutate && (
        <form className="card" style={{ marginBottom: 16 }} onSubmit={handleCreateIncident}>
          <h2 className="card-title">Open New Incident</h2>
          <div className="form-grid">
            <div>
              <label className="field-label" htmlFor="inc-title">Title</label>
              <input
                id="inc-title"
                className="input"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="field-label" htmlFor="inc-sev">Severity</label>
              <select
                id="inc-sev"
                className="select"
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value)}
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="inc-host">Host</label>
              <input
                id="inc-host"
                className="input mono"
                value={newHost}
                onChange={(e) => setNewHost(e.target.value)}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="inc-user">User</label>
              <input
                id="inc-user"
                className="input mono"
                value={newUser}
                onChange={(e) => setNewUser(e.target.value)}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="inc-ip">Source IP</label>
              <input
                id="inc-ip"
                className="input mono"
                value={newIp}
                onChange={(e) => setNewIp(e.target.value)}
              />
            </div>
          </div>
          <button type="submit" className="btn btn-primary">
            Create Incident
          </button>
        </form>
      )}

      {loading ? (
        <LoadingState message="Loading incidents..." />
      ) : incidents.length === 0 ? (
        <EmptyState
          title="No Incidents Open"
          description="Create an incident above or from a Splunk alert via the API."
        />
      ) : (
        <div className="card table-wrap" style={{ marginBottom: 18 }}>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Title</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Host / User</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => (
                <tr key={inc.incident_id}>
                  <td className="mono">{inc.incident_id}</td>
                  <td>{inc.title}</td>
                  <td><StatusBadge value={inc.severity} /></td>
                  <td><StatusBadge value={inc.status} /></td>
                  <td className="mono">{inc.host || "-"} / {inc.user || "-"}</td>
                  <td>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => void loadDetail(inc.incident_id)}
                    >
                      Investigate
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selected && (
        <div className="card" style={{ marginBottom: 18 }}>
          <div className="page-header" style={{ marginBottom: 12 }}>
            <div>
              <h2 className="card-title" style={{ marginBottom: 4 }}>
                {selected.incident_id} — {selected.title}
              </h2>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Host: <span className="mono">{selected.host || "N/A"}</span> | User:{" "}
                <span className="mono">{selected.user || "N/A"}</span> | IP:{" "}
                <span className="mono">{selected.source_ip || "N/A"}</span>
              </div>
            </div>
            {canMutate && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {(["investigating", "contained", "resolved", "closed"] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    className={`btn ${selected.status === st ? "btn-primary" : ""}`}
                    onClick={() => void handleStatusChange(st)}
                  >
                    {st}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="toolbar">
            <select
              className="select"
              aria-label="Filter timeline entry type"
              value={entryFilter}
              onChange={(e) => setEntryFilter(e.target.value)}
            >
              <option value="">All Timeline Entries</option>
              <option value="telemetry_event">Telemetry Events</option>
              <option value="note">Analyst Notes</option>
              <option value="evidence">Evidence</option>
            </select>
            <button
              type="button"
              className="btn"
              onClick={() => setSortOrder((s) => (s === "asc" ? "desc" : "asc"))}
            >
              Sort: {sortOrder.toUpperCase()}
            </button>
          </div>

          <h3 className="card-title">Chronological Investigation Timeline</h3>
          <div className="table-wrap" style={{ marginBottom: 16 }}>
            <table>
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Telemetry Time</th>
                  <th>Ingestion Time</th>
                  <th>Incident Time</th>
                  <th>Source</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {timeline.map((t, idx) => (
                  <tr key={`${t.entry_type}-${idx}`}>
                    <td className="mono">{t.entry_type}</td>
                    <td className="mono">{t.telemetry_timestamp ?? "Unavailable"}</td>
                    <td className="mono">{t.ingestion_timestamp ?? "Unavailable"}</td>
                    <td className="mono">{t.incident_timestamp}</td>
                    <td className="mono">{t.event_source}</td>
                    <td>{t.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {canMutate && (
            <form onSubmit={handleAddNote} style={{ marginBottom: 18 }}>
              <label className="field-label" htmlFor="inc-note">Add Investigation Note</label>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  id="inc-note"
                  className="input"
                  placeholder="Record analyst observations or decision rationale..."
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                />
                <button type="submit" className="btn">
                  Add Note
                </button>
              </div>
            </form>
          )}

          <div className="grid-2" style={{ marginBottom: 18 }}>
            <div>
              <h3 className="card-title">Linked Detections, Test Runs & MITRE</h3>
              <div style={{ fontSize: 13, marginBottom: 8 }}>
                <div><strong>Detections:</strong> <span className="mono">{selected.linked_detection_ids.join(", ") || "None"}</span></div>
                <div><strong>Test Runs:</strong> <span className="mono">{selected.linked_test_run_ids.join(", ") || "None"}</span></div>
                <div><strong>MITRE:</strong> <span className="mono">{selected.mitre_mappings.join(", ") || "None"}</span></div>
              </div>
              {canMutate && (
                <form onSubmit={handleAddLinks} style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input
                    className="input mono"
                    style={{ flex: 1, minWidth: 140 }}
                    placeholder="SENTINELX-WIN-001"
                    value={linkDetectionId}
                    onChange={(e) => setLinkDetectionId(e.target.value)}
                  />
                  <input
                    className="input mono"
                    style={{ flex: 1, minWidth: 140 }}
                    placeholder="RUN-..."
                    value={linkTestRunId}
                    onChange={(e) => setLinkTestRunId(e.target.value)}
                  />
                  <button type="submit" className="btn">Link</button>
                </form>
              )}
            </div>

            <div>
              <h3 className="card-title">Attach Telemetry Event</h3>
              {canMutate && (
                <form onSubmit={handleAttachEvent} className="form-grid" style={{ marginBottom: 0 }}>
                  <input
                    className="input mono"
                    placeholder="Source (e.g. WinEventLog:Security)"
                    value={evtSource}
                    onChange={(e) => setEvtSource(e.target.value)}
                    required
                  />
                  <input
                    className="input mono"
                    placeholder="Process (optional)"
                    value={evtProcess}
                    onChange={(e) => setEvtProcess(e.target.value)}
                  />
                  <input
                    className="input mono"
                    placeholder="Detection ID (optional)"
                    value={evtDetectionId}
                    onChange={(e) => setEvtDetectionId(e.target.value)}
                  />
                  <input
                    className="input mono"
                    placeholder="Telemetry ISO timestamp (optional)"
                    value={evtTelemetryTs}
                    onChange={(e) => setEvtTelemetryTs(e.target.value)}
                  />
                  <button type="submit" className="btn">Attach Event</button>
                </form>
              )}
            </div>
          </div>

          <h3 className="card-title">Attached Evidence ({selected.evidence_items.length})</h3>
          {canMutate && (
            <form onSubmit={handleAddEvidence} className="form-grid" style={{ marginBottom: 12 }}>
              <input
                className="input"
                placeholder="Evidence title"
                value={evTitle}
                onChange={(e) => setEvTitle(e.target.value)}
                required
              />
              <select
                className="select"
                aria-label="Evidence type"
                value={evType}
                onChange={(e) => setEvType(e.target.value)}
              >
                <option value="log_excerpt">log_excerpt</option>
                <option value="splunk_sid">splunk_sid</option>
                <option value="splunk_event">splunk_event</option>
                <option value="hash">hash</option>
                <option value="validation_run">validation_run</option>
                <option value="artifact_ref">artifact_ref</option>
              </select>
              <input
                className="input mono"
                placeholder="Reference value / log snippet / SID"
                value={evRef}
                onChange={(e) => setEvRef(e.target.value)}
                required
              />
              <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <input type="checkbox" checked={evSim} onChange={(e) => setEvSim(e.target.checked)} />
                <span>Simulated evidence</span>
              </label>
              <button type="submit" className="btn">Attach Evidence</button>
            </form>
          )}
          {selected.evidence_items.length > 0 && (
            <div className="table-wrap" style={{ marginBottom: 16 }}>
              <table>
                <thead>
                  <tr>
                    <th>Title</th>
                    <th>Type</th>
                    <th>Reference</th>
                    <th>Source Tag</th>
                    <th>Added By</th>
                  </tr>
                </thead>
                <tbody>
                  {selected.evidence_items.map((ev) => (
                    <tr key={ev.id}>
                      <td>{ev.title}</td>
                      <td className="mono">{ev.evidence_type}</td>
                      <td className="mono">{ev.reference_value}</td>
                      <td><StatusBadge value={ev.is_simulated ? "SIMULATED" : "REAL"} /></td>
                      <td>{ev.added_by}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3 className="card-title">Approval-Gated Response Simulator (Simulation Only)</h3>
          {canMutate && (
            <form onSubmit={handleRequestResponse} className="form-grid" style={{ marginBottom: 12 }}>
              <select
                className="select"
                aria-label="Response action type"
                value={respActionType}
                onChange={(e) => setRespActionType(e.target.value)}
              >
                <option value="simulated_account_lock">simulated_account_lock</option>
                <option value="simulated_host_isolation">simulated_host_isolation</option>
                <option value="simulated_ip_block">simulated_ip_block</option>
                <option value="simulated_escalation">simulated_escalation</option>
                <option value="simulated_evidence_collection">simulated_evidence_collection</option>
              </select>
              <input
                className="input mono"
                aria-label="Response target"
                placeholder="Target account/host/IP"
                value={respTarget}
                onChange={(e) => setRespTarget(e.target.value)}
                required
              />
              <input
                className="input"
                aria-label="Response reason"
                placeholder="Justification reason..."
                value={respReason}
                onChange={(e) => setRespReason(e.target.value)}
                required
              />
              <button type="submit" className="btn btn-primary">
                Request Simulation
              </button>
            </form>
          )}

          {responses.length === 0 ? (
            <p style={{ color: "var(--text-secondary)", margin: 0 }}>
              No response simulations requested for this incident.
            </p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Action ID</th>
                    <th>Type</th>
                    <th>Target</th>
                    <th>Approval</th>
                    <th>Execution</th>
                    <th>Outcome</th>
                    <th>Controls</th>
                  </tr>
                </thead>
                <tbody>
                  {responses.map((r) => (
                    <tr key={r.action_id}>
                      <td className="mono">{r.action_id}</td>
                      <td className="mono">{r.action_type}</td>
                      <td className="mono">{r.target_identifier}</td>
                      <td><StatusBadge value={r.approval_status} /></td>
                      <td><StatusBadge value={r.execution_status} /></td>
                      <td>{r.simulated_outcome_message || r.reason}</td>
                      <td style={{ display: "flex", gap: 6 }}>
                        {isAdmin && r.approval_status === "pending_approval" && (
                          <>
                            <button
                              type="button"
                              className="btn"
                              onClick={() => void handleResponseAction(r.action_id, "approve")}
                            >
                              Approve
                            </button>
                            <button
                              type="button"
                              className="btn btn-danger"
                              onClick={() => void handleResponseAction(r.action_id, "reject")}
                            >
                              Reject
                            </button>
                          </>
                        )}
                        {canMutate &&
                          r.approval_status === "approved" &&
                          r.execution_status === "not_executed" && (
                            <button
                              type="button"
                              className="btn btn-primary"
                              onClick={() => void handleResponseAction(r.action_id, "execute")}
                            >
                              Execute Simulation
                            </button>
                          )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {correlations.length > 0 && (
        <div className="card">
          <h2 className="card-title">Explainable Correlation Groups</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Confidence</th>
                  <th>Matched Fields</th>
                  <th>Incidents</th>
                  <th>Explanation</th>
                </tr>
              </thead>
              <tbody>
                {correlations.map((g) => (
                  <tr key={g.correlation_id}>
                    <td className="mono">{g.correlation_id}</td>
                    <td><StatusBadge value={g.confidence} /></td>
                    <td className="mono">{g.matched_fields.join(", ")}</td>
                    <td className="mono">{g.incident_ids.join(", ")}</td>
                    <td>{g.explanation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
