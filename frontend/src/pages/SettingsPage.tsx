import React, { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import { EmptyState, ErrorAlert, LoadingState } from "../components/StateViews";
import { HighlightText } from "../components/HighlightText";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type {
  AuditLog,
  SplunkFiredAlert,
  SplunkHealth,
  SplunkIndexInfo,
  SplunkSearchExecution,
} from "../types/api";
import { formatSplunkEvent } from "../utils/splunkEventFormatter";

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const canViewAudit = user?.role !== "viewer";
  const canQuerySplunk = user?.role !== "viewer";

  const [health, setHealth] = useState<SplunkHealth | null>(null);
  const [indexes, setIndexes] = useState<SplunkIndexInfo[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [alerts, setAlerts] = useState<SplunkFiredAlert[]>([]);
  const [eventResult, setEventResult] = useState<SplunkSearchExecution | null>(null);
  const [expandedRow, setExpandedRow] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [searchingEvents, setSearchingEvents] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  const [keyword, setKeyword] = useState("");
  const [evtIndex, setEvtIndex] = useState("*");
  const [evtSource, setEvtSource] = useState("");
  const [evtCode, setEvtCode] = useState("");
  const [evtHost, setEvtHost] = useState("");
  const [evtUser, setEvtUser] = useState("");
  const [evtIp, setEvtIp] = useState("");
  const [evtEarliest, setEvtEarliest] = useState("-24h");
  const [hasLoadedOnce, setHasLoadedOnce] = useState(false);

  const runEventQuery = useCallback(
    async (overrideIndex?: string, overrideKeyword?: string) => {
      setSearchingEvents(true);
      setExpandedRow(null);
      try {
        const params = new URLSearchParams();
        const idx = (overrideIndex ?? evtIndex).trim() || "*";
        const qVal = (overrideKeyword ?? keyword).trim();
        params.set("index", idx);
        if (qVal) params.set("q", qVal);
        if (evtSource.trim()) params.set("source", evtSource.trim());
        if (evtCode.trim()) params.set("event_code", evtCode.trim());
        if (evtHost.trim()) params.set("host", evtHost.trim());
        if (evtUser.trim()) params.set("user", evtUser.trim());
        if (evtIp.trim()) params.set("source_ip", evtIp.trim());
        params.set("earliest_time", evtEarliest.trim() || "-24h");
        params.set("limit", "25");
        const res = await api.splunkEvents(params);
        setEventResult(res);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Splunk event query failed.");
      } finally {
        setSearchingEvents(false);
      }
    },
    [evtCode, evtEarliest, evtHost, evtIndex, evtIp, evtSource, evtUser, keyword]
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    const errors: string[] = [];

    try {
      const h = await api.splunkHealth();
      setHealth(h);
      if (h.status === "connected" && canQuerySplunk) {
        const [idxRes, alertRes] = await Promise.allSettled([
          api.splunkIndexes(),
          api.splunkAlerts(),
        ]);
        if (idxRes.status === "fulfilled") {
          setIndexes(idxRes.value.indexes);
        }
        if (alertRes.status === "fulfilled") {
          setAlerts(alertRes.value.alerts);
        }
        await runEventQuery("*");
      }
    } catch (err) {
      errors.push(err instanceof ApiError ? err.message : "Failed to check Splunk connectivity.");
    }

    if (canViewAudit) {
      try {
        const logs = await api.listAuditLogs();
        setAuditLogs(logs);
      } catch (err) {
        errors.push(err instanceof ApiError ? err.message : "Failed to load audit logs.");
      }
    }

    if (errors.length > 0) {
      setError(errors.join(" | "));
    }
    setLoading(false);
    setHasLoadedOnce(true);
  }, [canQuerySplunk, canViewAudit, runEventQuery]);

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Debounced live text search across Splunk logs as the user types
  useEffect(() => {
    if (!hasLoadedOnce || health?.status !== "connected" || !canQuerySplunk) return;
    const timer = window.setTimeout(() => {
      void runEventQuery(evtIndex, keyword);
    }, 450);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [keyword]);

  const handleSearchEvents = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    await runEventQuery();
  };

  const handleCreateIncidentFromAlert = async (alert: SplunkFiredAlert) => {
    setError(null);
    setInfoMsg(null);
    try {
      const inc = await api.createIncidentFromSplunkAlert({
        alert_name: alert.savedsearch_name ?? alert.alert_name,
        severity: "high",
        splunk_sid: alert.sid ?? undefined,
      });
      setInfoMsg(`Created incident ${inc.incident_id} from Splunk alert.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create incident.");
    }
  };

  const handleCreateIncidentFromEvent = async (row: Record<string, unknown>) => {
    setError(null);
    setInfoMsg(null);
    try {
      const formatted = formatSplunkEvent(row);
      const hostVal = String(row.host ?? "");
      const userVal = String(row.user ?? row.Account_Name ?? row.TargetUserName ?? "");
      const ipVal = String(row.src_ip ?? row.Source_Network_Address ?? row.IpAddress ?? "");
      const inc = await api.createIncidentFromSplunkAlert({
        alert_name: `${formatted.title} on ${hostVal || "endpoint"}`,
        severity: "medium",
        host: hostVal,
        user: userVal,
        source_ip: ipVal,
        splunk_sid: eventResult?.sid ?? undefined,
        sample_events: [row],
      });
      setInfoMsg(`Created incident ${inc.incident_id} with attached Splunk event.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create incident from event.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Splunk Integration, Live Logs & Audit Trail</h1>
          <p className="page-subtitle">
            Search live Splunk Enterprise logs by keyword or field, inspect human-readable summaries, and view audit logs
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void load()}>
          Refresh & Test Connectivity
        </button>
      </div>

      {infoMsg && <div className="alert alert-info">{infoMsg}</div>}
      {error && <ErrorAlert message={error} />}
      {loading && <LoadingState message="Checking Splunk connectivity and fetching latest logs..." />}

      {!loading && health && (
        <div className="card" style={{ marginBottom: 18 }}>
          <h2 className="card-title">Splunk Enterprise REST Status</h2>
          <div className="grid-kpi" style={{ marginBottom: 8 }}>
            <div>
              <div className="kpi-label">Status</div>
              <StatusBadge value={health.status} />
            </div>
            <div>
              <div className="kpi-label">Base URL</div>
              <div className="mono">{health.base_url || "Not configured"}</div>
            </div>
            <div>
              <div className="kpi-label">TLS Verification</div>
              <div className="mono">{health.verify_tls ? "Enabled (true)" : "Disabled"}</div>
            </div>
            <div>
              <div className="kpi-label">Default Index</div>
              <div className="mono">{health.default_index}</div>
            </div>
            <div>
              <div className="kpi-label">Splunk Version</div>
              <div className="mono">{health.splunk_version ?? "N/A"}</div>
            </div>
          </div>
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>{health.message}</p>
        </div>
      )}

      {!loading && canQuerySplunk && (
        <div className="card" style={{ marginBottom: 18 }}>
          <h2 className="card-title">Live Splunk Security Event Explorer</h2>
          <form onSubmit={handleSearchEvents}>
            <div style={{ marginBottom: 12 }}>
              <label className="field-label" htmlFor="splunk-keyword-search">
                Quick Text Search (searches across all log text automatically as you type)
              </label>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  id="splunk-keyword-search"
                  className="input"
                  placeholder="Type any keyword (e.g. SentinelX_Test, powershell, failed, 4625, DESKTOP-01LOC5F)..."
                  value={keyword}
                  onChange={(e) => setKeyword(e.target.value)}
                />
                {keyword && (
                  <button type="button" className="btn" onClick={() => setKeyword("")}>
                    Clear
                  </button>
                )}
              </div>
            </div>

            <div className="form-grid">
              <select
                className="select mono"
                aria-label="Splunk Index"
                value={evtIndex}
                onChange={(e) => setEvtIndex(e.target.value)}
              >
                <option value="*">All User Indexes (*)</option>
                {indexes.map((idx) => (
                  <option key={idx.name} value={idx.name}>
                    {idx.name} ({idx.total_event_count} events)
                  </option>
                ))}
              </select>
              <input
                className="input mono"
                aria-label="Source filter"
                placeholder="Source (e.g. WinEventLog:Security)"
                value={evtSource}
                onChange={(e) => setEvtSource(e.target.value)}
              />
              <input
                className="input mono"
                aria-label="EventCode"
                placeholder="EventCode (blank = all)"
                value={evtCode}
                onChange={(e) => setEvtCode(e.target.value)}
              />
              <input
                className="input mono"
                aria-label="Host"
                placeholder="Host (optional)"
                value={evtHost}
                onChange={(e) => setEvtHost(e.target.value)}
              />
              <input
                className="input mono"
                aria-label="User"
                placeholder="User (optional)"
                value={evtUser}
                onChange={(e) => setEvtUser(e.target.value)}
              />
              <input
                className="input mono"
                aria-label="Source IP"
                placeholder="Source IP (optional)"
                value={evtIp}
                onChange={(e) => setEvtIp(e.target.value)}
              />
              <input
                className="input mono"
                aria-label="Earliest time"
                placeholder="Earliest (-24h, -7d)"
                value={evtEarliest}
                onChange={(e) => setEvtEarliest(e.target.value)}
              />
              <button type="submit" className="btn btn-primary" disabled={searchingEvents}>
                {searchingEvents ? "Searching Splunk..." : "Search Splunk Logs"}
              </button>
            </div>
          </form>

          {eventResult && (
            <div style={{ marginTop: 12 }}>
              <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 8 }}>
                SID: <span className="mono">{eventResult.sid}</span> | Returned:{" "}
                <strong>{eventResult.result_count}</strong> | Scanned: {eventResult.scan_count}
              </div>
              {eventResult.results.length === 0 ? (
                <EmptyState
                  title="No Matching Splunk Events"
                  description="Try clearing filters, changing the keyword, or expanding Earliest to '-7d' or '-30d'."
                />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Host & Index</th>
                        <th>Human-Readable Event Summary</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {eventResult.results.map((row, idx) => {
                        const formatted = formatSplunkEvent(row);
                        const isExpanded = expandedRow === idx;
                        return (
                          <React.Fragment key={`spl-evt-${idx}`}>
                            <tr>
                              <td className="mono" title={String(row._time ?? "")}>
                                {formatted.formattedTime}
                              </td>
                              <td>
                                <div className="mono">
                                  <HighlightText text={String(row.host ?? "-")} query={keyword} />
                                </div>
                                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                                  index:{" "}
                                  <span className="mono">
                                    <HighlightText text={String(row.index ?? "-")} query={keyword} />
                                  </span>
                                </div>
                              </td>
                              <td style={{ maxWidth: 520 }}>
                                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                                  <HighlightText text={formatted.title} query={keyword} />
                                </div>
                                <div style={{ color: "var(--text-secondary)", marginBottom: 6 }}>
                                  <HighlightText text={formatted.headline} query={keyword} />
                                </div>
                                {formatted.details.length > 0 && (
                                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                                    {formatted.details.map((d, dIdx) => (
                                      <span key={dIdx} className="badge badge-info">
                                        {d.label}:{" "}
                                        <HighlightText text={d.value} query={keyword} />
                                      </span>
                                    ))}
                                  </div>
                                )}
                              </td>
                              <td>
                                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                  <button
                                    type="button"
                                    className="btn"
                                    onClick={() => setExpandedRow(isExpanded ? null : idx)}
                                  >
                                    {isExpanded ? "Hide Raw" : "Full Log"}
                                  </button>
                                  <button
                                    type="button"
                                    className="btn"
                                    onClick={() => void handleCreateIncidentFromEvent(row)}
                                  >
                                    Create Incident
                                  </button>
                                </div>
                              </td>
                            </tr>
                            {isExpanded && (
                              <tr>
                                <td colSpan={4}>
                                  <pre className="code-block" style={{ margin: 0 }}>
                                    <HighlightText text={formatted.fullMessage} query={keyword} />
                                  </pre>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {!loading && alerts.length > 0 && (
        <div className="card" style={{ marginBottom: 18 }}>
          <h2 className="card-title">Fired Splunk Alerts</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Alert Name</th>
                  <th>Severity</th>
                  <th>Triggered</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a, idx) => (
                  <tr key={`${a.alert_name}-${idx}`}>
                    <td>{a.savedsearch_name ?? a.alert_name}</td>
                    <td>{String(a.severity ?? "N/A")}</td>
                    <td className="mono">{a.triggered_time ?? "N/A"}</td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => void handleCreateIncidentFromAlert(a)}
                      >
                        Create Incident
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {!loading && canViewAudit && (
        <div className="card">
          <h2 className="card-title">Recent Security Audit Logs (SentinelX Application Actions)</h2>
          {auditLogs.length === 0 ? (
            <EmptyState title="No Audit Entries" description="Actions performed in SentinelX appear here." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {auditLogs.map((log) => (
                    <tr key={log.id}>
                      <td className="mono">{log.created_at}</td>
                      <td>{log.actor_username} <span className="mono">({log.actor_role})</span></td>
                      <td className="mono">{log.action}</td>
                      <td className="mono">{log.resource_type}:{log.resource_id}</td>
                      <td><StatusBadge value={log.outcome} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
