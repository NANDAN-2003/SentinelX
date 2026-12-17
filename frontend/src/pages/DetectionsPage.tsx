import React, { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import { EmptyState, ErrorAlert, LoadingState } from "../components/StateViews";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type {
  Detection,
  DetectionValidationResult,
  DetectionVersion,
  SplunkPreflight,
  SplunkSearchExecution,
} from "../types/api";

export const DetectionsPage: React.FC = () => {
  const { user } = useAuth();
  const canEdit = user?.role === "admin" || user?.role === "detection_engineer";
  const canRun = user?.role !== "viewer";

  const [detections, setDetections] = useState<Detection[]>([]);
  const [selected, setSelected] = useState<Detection | null>(null);
  const [versions, setVersions] = useState<DetectionVersion[]>([]);
  const [configCheck, setConfigCheck] = useState<DetectionValidationResult | null>(null);
  const [preflight, setPreflight] = useState<SplunkPreflight | null>(null);
  const [splunkRun, setSplunkRun] = useState<SplunkSearchExecution | null>(null);

  const [search, setSearch] = useState("");
  const [platform, setPlatform] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [importFormat, setImportFormat] = useState<"json" | "yaml">("json");
  const [importContent, setImportContent] = useState("");
  const [importOverwrite, setImportOverwrite] = useState(false);
  const [exportBundle, setExportBundle] = useState<string | null>(null);
  const [showEdit, setShowEdit] = useState(false);
  const [editDet, setEditDet] = useState({
    name: "",
    severity: "medium",
    spl_query: "",
    description: "",
    false_positive_considerations: "",
    required_telemetry: "",
    known_limitations: "",
    change_summary: "",
  });
  const [newDet, setNewDet] = useState({
    detection_id: "",
    name: "",
    platform: "Windows",
    category: "Authentication",
    severity: "medium",
    mitre_tactic: "",
    mitre_technique: "",
    spl_query: "",
    description: "",
  });

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set("search", search.trim());
      if (platform) params.set("platform", platform);
      if (statusFilter) params.set("status", statusFilter);
      const list = await api.listDetections(params);
      setDetections(list);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load detections.");
    } finally {
      setLoading(false);
    }
  }, [platform, search, statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const inspectDetection = async (det: Detection) => {
    setSelected(det);
    setConfigCheck(null);
    setPreflight(null);
    setSplunkRun(null);
    try {
      const vers = await api.listDetectionVersions(det.detection_id);
      setVersions(vers);
    } catch {
      setVersions([]);
    }
  };

  const handleSyncRepo = async () => {
    setError(null);
    setActionMsg(null);
    try {
      const res = await api.syncRepo();
      setActionMsg(
        `Synced repository: ${res.detections_imported} imported, ${res.detections_skipped} skipped, ${res.mitre_rows_synced} MITRE rows.`
      );
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Repository sync failed.");
    }
  };

  const handleToggleStatus = async (det: Detection) => {
    setError(null);
    try {
      const updated =
        det.status === "enabled"
          ? await api.disableDetection(det.detection_id)
          : await api.enableDetection(det.detection_id);
      setSelected(updated);
      await load();
      await inspectDetection(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update detection status.");
    }
  };

  const handleValidateConfig = async (det: Detection) => {
    setError(null);
    try {
      const res = await api.validateDetection(det.detection_id);
      setConfigCheck(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Validation check failed.");
    }
  };

  const handleRunInSplunk = async (det: Detection) => {
    setError(null);
    setSplunkRun(null);
    try {
      const res = await api.runDetectionInSplunk(det.detection_id);
      setSplunkRun(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Splunk search failed.");
    }
  };

  const handlePreflightInSplunk = async (det: Detection) => {
    setError(null);
    setPreflight(null);
    try {
      const res = await api.preflightDetectionInSplunk(det.detection_id);
      setPreflight(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Splunk pre-flight check failed.");
    }
  };

  const handleCreateDetection = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createDetection(newDet);
      setShowCreate(false);
      setNewDet({
        detection_id: "",
        name: "",
        platform: "Windows",
        category: "Authentication",
        severity: "medium",
        mitre_tactic: "",
        mitre_technique: "",
        spl_query: "",
        description: "",
      });
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create detection.");
    }
  };

  const openEditForm = (det: Detection) => {
    setEditDet({
      name: det.name,
      severity: det.severity,
      spl_query: det.spl_query,
      description: det.description,
      false_positive_considerations: det.false_positive_considerations,
      required_telemetry: det.required_telemetry,
      known_limitations: det.known_limitations,
      change_summary: `Updated ${det.detection_id}`,
    });
    setShowEdit(true);
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setError(null);
    try {
      const updated = await api.updateDetection(selected.detection_id, editDet);
      setShowEdit(false);
      setActionMsg(`Saved ${updated.detection_id} v${updated.version}.`);
      await load();
      await inspectDetection(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update detection.");
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const imported = await api.importDetection(importFormat, importContent, importOverwrite);
      setShowImport(false);
      setImportContent("");
      setActionMsg(`Imported ${imported.detection_id} (v${imported.version}).`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Import failed.");
    }
  };

  const handleExport = async (det: Detection) => {
    setError(null);
    try {
      const res = await api.exportDetection(det.detection_id);
      setExportBundle(JSON.stringify(res.metadata, null, 2));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Export failed.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Detection Management</h1>
          <p className="page-subtitle">
            Manage SPL detection lifecycle, versions, safety checks, and Splunk execution
          </p>
        </div>
        {canEdit && (
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button type="button" className="btn" onClick={() => void handleSyncRepo()}>
              Sync Repo (.spl & MITRE)
            </button>
            <button type="button" className="btn" onClick={() => setShowImport((prev) => !prev)}>
              {showImport ? "Close Import" : "Import JSON/YAML"}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setShowCreate((prev) => !prev)}
            >
              {showCreate ? "Cancel" : "New Detection"}
            </button>
          </div>
        )}
      </div>

      {actionMsg && <div className="alert alert-info">{actionMsg}</div>}
      {error && <ErrorAlert message={error} />}

      {showImport && canEdit && (
        <form className="card" style={{ marginBottom: 16 }} onSubmit={handleImport}>
          <h2 className="card-title">Import Detection Definition</h2>
          <div className="toolbar">
            <select
              className="select"
              aria-label="Import format"
              value={importFormat}
              onChange={(e) => setImportFormat(e.target.value as "json" | "yaml")}
            >
              <option value="json">JSON</option>
              <option value="yaml">YAML</option>
            </select>
            <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <input
                type="checkbox"
                checked={importOverwrite}
                onChange={(e) => setImportOverwrite(e.target.checked)}
              />
              <span>Create new version if detection ID exists</span>
            </label>
          </div>
          <textarea
            className="textarea mono"
            rows={6}
            placeholder="Paste detection JSON or YAML payload..."
            value={importContent}
            onChange={(e) => setImportContent(e.target.value)}
            required
          />
          <div style={{ marginTop: 10 }}>
            <button type="submit" className="btn btn-primary">
              Import Detection
            </button>
          </div>
        </form>
      )}

      {showCreate && canEdit && (
        <form className="card" style={{ marginBottom: 16 }} onSubmit={handleCreateDetection}>
          <h2 className="card-title">Create New Detection</h2>
          <div className="form-grid">
            <div>
              <label className="field-label" htmlFor="det-id">Detection ID</label>
              <input
                id="det-id"
                className="input mono"
                placeholder="SENTINELX-WIN-002"
                value={newDet.detection_id}
                onChange={(e) => setNewDet({ ...newDet, detection_id: e.target.value.toUpperCase() })}
                required
              />
            </div>
            <div>
              <label className="field-label" htmlFor="det-name">Name</label>
              <input
                id="det-name"
                className="input"
                value={newDet.name}
                onChange={(e) => setNewDet({ ...newDet, name: e.target.value })}
                required
              />
            </div>
            <div>
              <label className="field-label" htmlFor="det-platform">Platform</label>
              <select
                id="det-platform"
                className="select"
                value={newDet.platform}
                onChange={(e) => setNewDet({ ...newDet, platform: e.target.value })}
              >
                <option value="Windows">Windows</option>
                <option value="Linux">Linux</option>
                <option value="Network">Network</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="det-severity">Severity</label>
              <select
                id="det-severity"
                className="select"
                value={newDet.severity}
                onChange={(e) => setNewDet({ ...newDet, severity: e.target.value })}
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="det-tactic">MITRE Tactic</label>
              <input
                id="det-tactic"
                className="input"
                placeholder="TA0002 - Execution"
                value={newDet.mitre_tactic}
                onChange={(e) => setNewDet({ ...newDet, mitre_tactic: e.target.value })}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="det-tech">MITRE Technique</label>
              <input
                id="det-tech"
                className="input"
                placeholder="T1059.001 - PowerShell"
                value={newDet.mitre_technique}
                onChange={(e) => setNewDet({ ...newDet, mitre_technique: e.target.value })}
              />
            </div>
          </div>
          <div style={{ marginBottom: 12 }}>
            <label className="field-label" htmlFor="det-spl">SPL Query</label>
            <textarea
              id="det-spl"
              className="textarea mono"
              rows={4}
              value={newDet.spl_query}
              onChange={(e) => setNewDet({ ...newDet, spl_query: e.target.value })}
              required
            />
          </div>
          <button type="submit" className="btn btn-primary">
            Save Detection
          </button>
        </form>
      )}

      <div className="toolbar">
        <input
          className="input"
          aria-label="Search detections"
          placeholder="Search ID, name, technique..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className="select"
          aria-label="Filter by platform"
          value={platform}
          onChange={(e) => setPlatform(e.target.value)}
        >
          <option value="">All Platforms</option>
          <option value="Windows">Windows</option>
          <option value="Linux">Linux</option>
        </select>
        <select
          className="select"
          aria-label="Filter by status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="">All Statuses</option>
          <option value="enabled">enabled</option>
          <option value="disabled">disabled</option>
          <option value="draft">draft</option>
        </select>
      </div>

      {loading ? (
        <LoadingState message="Loading detections..." />
      ) : detections.length === 0 ? (
        <EmptyState
          title="No Detections Found"
          description="Use 'Sync Repo (.spl & MITRE)' to import SENTINELX-WIN-001 or create a new detection."
        />
      ) : (
        <div className="card table-wrap" style={{ marginBottom: 18 }}>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Name</th>
                <th>Platform</th>
                <th>Severity</th>
                <th>MITRE</th>
                <th>Version</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {detections.map((d) => (
                <tr key={d.detection_id}>
                  <td className="mono">{d.detection_id}</td>
                  <td>{d.name}</td>
                  <td>{d.platform}</td>
                  <td><StatusBadge value={d.severity} /></td>
                  <td className="mono">{d.mitre_technique || "Unmapped"}</td>
                  <td className="mono">v{d.version}</td>
                  <td><StatusBadge value={d.status} /></td>
                  <td>
                    <button type="button" className="btn" onClick={() => void inspectDetection(d)}>
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selected && (
        <div className="card">
          <div className="page-header" style={{ marginBottom: 12 }}>
            <div>
              <h2 className="card-title" style={{ marginBottom: 2 }}>
                {selected.detection_id} — {selected.name}
              </h2>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Author: {selected.author} | Category: {selected.category} | Version v{selected.version}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button type="button" className="btn" onClick={() => void handleValidateConfig(selected)}>
                Validate Config
              </button>
              <button type="button" className="btn" onClick={() => void handleExport(selected)}>
                Export JSON
              </button>
              {canRun && (
                <>
                  <button type="button" className="btn" onClick={() => void handlePreflightInSplunk(selected)}>
                    Splunk Pre-flight
                  </button>
                  <button type="button" className="btn" onClick={() => void handleRunInSplunk(selected)}>
                    Run in Splunk (-24h)
                  </button>
                </>
              )}
              {canEdit && (
                <>
                  <button type="button" className="btn" onClick={() => openEditForm(selected)}>
                    Edit / New Version
                  </button>
                  <button type="button" className="btn" onClick={() => void handleToggleStatus(selected)}>
                    {selected.status === "enabled" ? "Disable" : "Enable"}
                  </button>
                </>
              )}
            </div>
          </div>

          {showEdit && canEdit && (
            <form
              onSubmit={handleSaveEdit}
              style={{
                border: "1px solid var(--border-strong)",
                borderRadius: 6,
                padding: 12,
                marginBottom: 14,
              }}
            >
              <h3 className="card-title">Edit {selected.detection_id} (Creates v{selected.version + 1})</h3>
              <div className="form-grid">
                <div>
                  <label className="field-label" htmlFor="edit-name">Name</label>
                  <input
                    id="edit-name"
                    className="input"
                    value={editDet.name}
                    onChange={(e) => setEditDet({ ...editDet, name: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label className="field-label" htmlFor="edit-sev">Severity</label>
                  <select
                    id="edit-sev"
                    className="select"
                    value={editDet.severity}
                    onChange={(e) => setEditDet({ ...editDet, severity: e.target.value })}
                  >
                    <option value="low">low</option>
                    <option value="medium">medium</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </select>
                </div>
                <div>
                  <label className="field-label" htmlFor="edit-summary">Change Summary</label>
                  <input
                    id="edit-summary"
                    className="input"
                    value={editDet.change_summary}
                    onChange={(e) => setEditDet({ ...editDet, change_summary: e.target.value })}
                    required
                  />
                </div>
              </div>
              <div style={{ marginBottom: 10 }}>
                <label className="field-label" htmlFor="edit-spl">SPL Query</label>
                <textarea
                  id="edit-spl"
                  className="textarea mono"
                  rows={4}
                  value={editDet.spl_query}
                  onChange={(e) => setEditDet({ ...editDet, spl_query: e.target.value })}
                  required
                />
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button type="submit" className="btn btn-primary">Save Version</button>
                <button type="button" className="btn" onClick={() => setShowEdit(false)}>Cancel</button>
              </div>
            </form>
          )}

          {exportBundle && (
            <div className="alert alert-info">
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
                <strong>Exported Detection Definition</strong>
                <button type="button" className="btn" onClick={() => setExportBundle(null)}>Close</button>
              </div>
              <pre className="code-block">{exportBundle}</pre>
            </div>
          )}

          <p>{selected.description || "No description provided."}</p>
          <div className="code-block" style={{ marginBottom: 12 }}>{selected.spl_query}</div>

          <div className="grid-2" style={{ marginBottom: 12 }}>
            <div>
              <strong>Required Telemetry:</strong>{" "}
              <span style={{ color: "var(--text-secondary)" }}>
                {selected.required_telemetry || "Not documented"}
              </span>
            </div>
            <div>
              <strong>False-Positive Notes:</strong>{" "}
              <span style={{ color: "var(--text-secondary)" }}>
                {selected.false_positive_considerations || "Not documented"}
              </span>
            </div>
          </div>

          {configCheck && (
            <div className={`alert ${configCheck.valid ? "alert-info" : "alert-error"}`}>
              <strong>Config Check ({configCheck.valid ? "VALID" : "INVALID"}):</strong>{" "}
              {configCheck.errors.length === 0 && configCheck.warnings.length === 0
                ? "No issues found."
                : [...configCheck.errors, ...configCheck.warnings].join(" | ")}
            </div>
          )}

          {preflight && (
            <div className={`alert ${preflight.status === "ready" ? "alert-info" : "alert-error"}`}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                <strong>Splunk Pre-flight:</strong>
                <StatusBadge value={preflight.status} />
                <span className="mono">Events: {preflight.event_count}</span>
              </div>
              <ul style={{ margin: "6px 0", paddingLeft: 18 }}>
                {preflight.checks.map((chk) => (
                  <li key={chk.name}>
                    <StatusBadge value={chk.status} /> <strong className="mono">{chk.name}:</strong> {chk.detail}
                  </li>
                ))}
              </ul>
              {preflight.recommendations.length > 0 && (
                <div style={{ fontSize: 12 }}>
                  <strong>Recommendations:</strong> {preflight.recommendations.join(" | ")}
                </div>
              )}
            </div>
          )}

          {splunkRun && (
            <div className="alert alert-info">
              <strong>Splunk SID {splunkRun.sid}:</strong> {splunkRun.result_count} result(s) in{" "}
              {splunkRun.run_duration_seconds}s
              {splunkRun.warnings && splunkRun.warnings.length > 0 && (
                <div style={{ marginTop: 6, fontSize: 12 }}>
                  <strong>Warnings:</strong> {splunkRun.warnings.join(" | ")}
                </div>
              )}
              <pre className="code-block" style={{ marginTop: 8 }}>
                {JSON.stringify(splunkRun.results.slice(0, 5), null, 2)}
              </pre>
            </div>
          )}

          {versions.length > 0 && (
            <div>
              <h3 className="card-title">Version History</h3>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Version</th>
                      <th>Status</th>
                      <th>Changed By</th>
                      <th>Summary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {versions.map((v) => (
                      <tr key={v.id}>
                        <td className="mono">v{v.version}</td>
                        <td><StatusBadge value={v.status} /></td>
                        <td>{v.changed_by}</td>
                        <td>{v.change_summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
