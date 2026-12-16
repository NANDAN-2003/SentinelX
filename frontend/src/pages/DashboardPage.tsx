import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError } from "../api/client";
import { EmptyState, ErrorAlert, LoadingState } from "../components/StateViews";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type { DashboardSummary, SplunkFiredAlert } from "../types/api";

export const DashboardPage: React.FC = () => {
  const { user } = useAuth();
  const navigate = useNavigate();
  const canCreateIncident = user?.role !== "viewer";
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [demoMode, setDemoMode] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [alertMsg, setAlertMsg] = useState<string | null>(null);

  const load = useCallback(async (useDemo: boolean) => {
    setLoading(true);
    setError(null);
    try {
      const res = useDemo ? await api.dashboardDemo() : await api.dashboardSummary();
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load dashboard metrics.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(demoMode);
  }, [demoMode, load]);

  const handleCreateFromAlert = async (alert: SplunkFiredAlert) => {
    setError(null);
    setAlertMsg(null);
    try {
      const created = await api.createIncidentFromSplunkAlert({
        alert_name: alert.savedsearch_name ?? alert.alert_name,
        severity: "high",
        splunk_sid: alert.sid ?? undefined,
      });
      setAlertMsg(`Created incident ${created.incident_id} from Splunk alert.`);
      await load(demoMode);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create incident from alert.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">SOC Operations Dashboard</h1>
          <p className="page-subtitle">
            Live detection quality, validation metrics, incident triage, and Splunk health
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className={`btn ${demoMode ? "btn-primary" : ""}`}
            onClick={() => setDemoMode((prev) => !prev)}
          >
            {demoMode ? "Exit Demo Mode" : "Preview Demo Mode"}
          </button>
          <button type="button" className="btn" onClick={() => void load(demoMode)}>
            Refresh
          </button>
        </div>
      </div>

      {data?.is_demo_mode && (
        <div className="alert alert-warn" role="status">
          <strong>DEMO MODE ACTIVE:</strong> Displaying clearly labeled illustrative sample data.
          Toggle off Demo Mode to view real SentinelX database and Splunk metrics.
        </div>
      )}

      {alertMsg && (
        <div className="alert alert-info" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span>{alertMsg}</span>
          <button type="button" className="btn" onClick={() => navigate("/incidents")}>
            Open Incidents
          </button>
        </div>
      )}

      {error && <ErrorAlert message={error} onRetry={() => void load(demoMode)} />}
      {loading && <LoadingState message="Loading SOC metrics..." />}

      {!loading && data && (
        <>
          <div className="grid-kpi">
            <div className="card">
              <div className="kpi-label">Total Detections</div>
              <div className="kpi-value">{data.total_detections}</div>
              <div className="kpi-sub">{data.enabled_detections} enabled / {data.disabled_detections} disabled</div>
            </div>
            <div className="card">
              <div className="kpi-label">Validation Pass Rate</div>
              <div className="kpi-value">{data.validation_summary.pass_rate_percent}%</div>
              <div className="kpi-sub">
                {data.validation_summary.pass_count} pass / {data.validation_summary.fail_count} fail (
                {data.validation_fail_rate_percent}%)
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Open Incidents</div>
              <div className="kpi-value">{data.open_incidents}</div>
              <div className="kpi-sub">{data.total_incidents} total recorded</div>
            </div>
            <div className="card">
              <div className="kpi-label">MITRE Coverage</div>
              <div className="kpi-value">{data.mitre_covered_techniques_count}</div>
              <div className="kpi-sub">Techniques backed by detections</div>
            </div>
            <div className="card">
              <div className="kpi-label">Splunk Connectivity</div>
              <div style={{ marginTop: 6 }}>
                <StatusBadge value={data.splunk_health.status} />
              </div>
              <div className="kpi-sub">{data.splunk_health.message}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Pending Response Approvals</div>
              <div className="kpi-value">{data.pending_response_approvals}</div>
              <div className="kpi-sub">Simulation-only containment queue</div>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <h2 className="card-title">Incident Severity Distribution</h2>
              {data.total_incidents === 0 ? (
                <EmptyState
                  title="No Incidents Recorded"
                  description="Create an incident from a Splunk alert or analyst selection to populate severity metrics."
                />
              ) : (
                (["critical", "high", "medium", "low"] as const).map((sev) => {
                  const count = data.incident_severity_distribution[sev] ?? 0;
                  const pct = data.total_incidents > 0 ? Math.round((count / data.total_incidents) * 100) : 0;
                  return (
                    <div key={sev} className="bar-row">
                      <span style={{ width: 72, textTransform: "capitalize" }}>{sev}</span>
                      <div className="bar-track" aria-label={`${sev} severity ${count}`}>
                        <div className="bar-fill" style={{ width: `${pct}%` }} />
                      </div>
                      <span className="mono" style={{ width: 40, textAlign: "right" }}>
                        {count}
                      </span>
                    </div>
                  );
                })
              )}
            </div>

            <div className="card">
              <h2 className="card-title">Detection & Investigation Activity Over Time</h2>
              {data.activity_over_time.length === 0 ? (
                <EmptyState
                  title="No Activity Recorded Yet"
                  description="Run validation tests, simulations, or open incidents to view daily activity."
                />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Date</th>
                        <th>Validations</th>
                        <th>Simulations</th>
                        <th>Incidents</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.activity_over_time.map((pt) => (
                        <tr key={pt.date}>
                          <td className="mono">{pt.date}</td>
                          <td>{pt.validation_runs}</td>
                          <td>{pt.simulations_run}</td>
                          <td>{pt.incidents_opened}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <h2 className="card-title">Recent Validation Runs</h2>
              {data.recent_validation_runs.length === 0 ? (
                <EmptyState
                  title="No Validation Runs Yet"
                  description="Seed or run detection tests in the Validation Engine."
                />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Test ID</th>
                        <th>Detection</th>
                        <th>Status</th>
                        <th>Matches</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_validation_runs.map((r) => (
                        <tr key={r.run_id}>
                          <td className="mono">{r.test_id}</td>
                          <td className="mono">{r.detection_id}</td>
                          <td>
                            <StatusBadge value={r.status} />
                          </td>
                          <td>{r.matched_count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="card">
              <h2 className="card-title">Recent Splunk Alerts</h2>
              {!data.splunk_alerts_available ? (
                <EmptyState
                  title="Splunk Alerts Unavailable"
                  description={`Splunk status is '${data.splunk_health.status}'. Configure and connect Splunk Enterprise to display live fired alerts.`}
                />
              ) : data.recent_alerts.length === 0 ? (
                <EmptyState
                  title="No Recent Fired Alerts"
                  description="Splunk is connected and reported 0 fired alerts."
                />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Alert Name</th>
                        <th>Severity</th>
                        <th>Triggered</th>
                        {canCreateIncident && !data.is_demo_mode && <th>Action</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_alerts.map((a, idx) => (
                        <tr key={`${a.alert_name}-${idx}`}>
                          <td>{a.savedsearch_name ?? a.alert_name}</td>
                          <td>{String(a.severity ?? "N/A")}</td>
                          <td className="mono">{a.triggered_time ?? "N/A"}</td>
                          {canCreateIncident && !data.is_demo_mode && (
                            <td>
                              <button
                                type="button"
                                className="btn"
                                onClick={() => void handleCreateFromAlert(a)}
                              >
                                Create Incident
                              </button>
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
