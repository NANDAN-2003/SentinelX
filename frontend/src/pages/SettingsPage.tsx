import React, { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import { EmptyState, ErrorAlert, LoadingState } from "../components/StateViews";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type { AuditLog, SplunkHealth } from "../types/api";

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const canViewAudit = user?.role !== "viewer";

  const [health, setHealth] = useState<SplunkHealth | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const h = await api.splunkHealth();
      setHealth(h);
      if (canViewAudit) {
        const logs = await api.listAuditLogs();
        setAuditLogs(logs);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load integration settings.");
    } finally {
      setLoading(false);
    }
  }, [canViewAudit]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Splunk Integration & Audit Trail</h1>
          <p className="page-subtitle">
            Connectivity diagnostics (secrets remain strictly on backend) and security audit history
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void load()}>
          Test Connectivity
        </button>
      </div>

      {error && <ErrorAlert message={error} />}
      {loading && <LoadingState message="Checking Splunk connectivity..." />}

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

      {!loading && canViewAudit && (
        <div className="card">
          <h2 className="card-title">Recent Security Audit Logs</h2>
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
