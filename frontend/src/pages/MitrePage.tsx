import React, { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import { EmptyState, ErrorAlert, LoadingState } from "../components/StateViews";
import { useAuth } from "../context/AuthContext";
import type { MitreCoverage } from "../types/api";

export const MitrePage: React.FC = () => {
  const { user } = useAuth();
  const canSync = user?.role === "admin" || user?.role === "detection_engineer";

  const [coverage, setCoverage] = useState<MitreCoverage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.mitreCoverage();
      setCoverage(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load MITRE coverage.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSync = async () => {
    setError(null);
    try {
      await api.syncMitre();
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "MITRE CSV sync failed.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">MITRE ATT&CK Detection Coverage</h1>
          <p className="page-subtitle">
            Coverage is computed strictly from mappings backed by actual SentinelX detection rules
          </p>
        </div>
        {canSync && (
          <button type="button" className="btn btn-primary" onClick={() => void handleSync()}>
            Sync mitre/attack-mapping.csv
          </button>
        )}
      </div>

      {error && <ErrorAlert message={error} />}
      {loading && <LoadingState message="Loading MITRE coverage..." />}

      {!loading && coverage && (
        <>
          <div className="grid-kpi">
            <div className="card">
              <div className="kpi-label">CSV Mapping Rows</div>
              <div className="kpi-value">{coverage.total_mappings}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Verified Covered Techniques</div>
              <div className="kpi-value">{coverage.covered_techniques_count}</div>
            </div>
          </div>

          {coverage.items.length === 0 ? (
            <EmptyState
              title="No Covered Techniques"
              description="Sync detections and MITRE CSV to verify technique coverage."
            />
          ) : (
            <div className="card table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Tactic</th>
                    <th>Technique</th>
                    <th>Sub-Technique</th>
                    <th>Detections</th>
                    <th>Enabled</th>
                  </tr>
                </thead>
                <tbody>
                  {coverage.items.map((item) => (
                    <tr key={`${item.tactic_id}-${item.technique_id}-${item.sub_technique_id}`}>
                      <td>
                        <span className="mono">{item.tactic_id}</span> — {item.tactic_name}
                      </td>
                      <td>
                        <span className="mono">{item.technique_id}</span> — {item.technique_name}
                      </td>
                      <td>
                        {item.sub_technique_id ? (
                          <>
                            <span className="mono">{item.sub_technique_id}</span> —{" "}
                            {item.sub_technique_name}
                          </>
                        ) : (
                          "N/A"
                        )}
                      </td>
                      <td className="mono">{item.detection_ids.join(", ")}</td>
                      <td>{item.enabled_detection_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
};
