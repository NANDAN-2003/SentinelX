import React, { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import { EmptyState, ErrorAlert, LoadingState } from "../components/StateViews";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type { SimulationRun, SimulationScenario } from "../types/api";

export const SimulationsPage: React.FC = () => {
  const { user } = useAuth();
  const canSeed = user?.role === "admin" || user?.role === "detection_engineer";
  const canRun = user?.role !== "viewer";

  const [scenarios, setScenarios] = useState<SimulationScenario[]>([]);
  const [runs, setRuns] = useState<SimulationRun[]>([]);
  const [selected, setSelected] = useState<SimulationScenario | null>(null);
  const [executionMode, setExecutionMode] = useState<"synthetic_preview" | "splunk_hec">("synthetic_preview");
  const [testAccount, setTestAccount] = useState("SentinelX_Test");
  const [sourceHost, setSourceHost] = useState("SENTINELX-LAB-WIN11");
  const [confirmExec, setConfirmExec] = useState(false);
  const [confirmExt, setConfirmExt] = useState(false);
  const [runValidation, setRunValidation] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sc, rn] = await Promise.all([
        api.listSimulationScenarios(),
        api.listSimulationRuns(),
      ]);
      setScenarios(sc);
      setRuns(rn);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load simulation data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSeed = async () => {
    setError(null);
    try {
      await api.seedSimulationDefaults();
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to seed simulation scenarios.");
    }
  };

  const handleExecute = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setError(null);
    try {
      await api.runSimulation(selected.scenario_id, {
        execution_mode: executionMode,
        test_account: testAccount,
        source_host: sourceHost,
        confirm_execution: confirmExec,
        confirm_external_target: confirmExt,
        run_linked_validation: runValidation,
      });
      setSelected(null);
      setConfirmExec(false);
      setConfirmExt(false);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Simulation execution failed.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Controlled Security Simulations</h1>
          <p className="page-subtitle">
            Benign synthetic replay and isolated lab scenarios explicitly tagged as simulated telemetry
          </p>
        </div>
        {canSeed && (
          <button type="button" className="btn btn-primary" onClick={() => void handleSeed()}>
            Seed Safe Scenarios
          </button>
        )}
      </div>

      {error && <ErrorAlert message={error} />}
      {loading && <LoadingState message="Loading simulation scenarios..." />}

      {selected && canRun && (
        <form className="card" style={{ marginBottom: 18 }} onSubmit={handleExecute}>
          <h2 className="card-title">
            Configure Simulation: {selected.scenario_id} — {selected.name}
          </h2>
          <p style={{ color: "var(--text-secondary)", marginTop: 0 }}>{selected.safety_notes}</p>
          <div className="form-grid">
            <div>
              <label className="field-label" htmlFor="sim-mode">Execution Mode</label>
              <select
                id="sim-mode"
                className="select"
                value={executionMode}
                onChange={(e) =>
                  setExecutionMode(e.target.value as "synthetic_preview" | "splunk_hec")
                }
              >
                <option value="synthetic_preview">Synthetic Preview (Local Safe Dry-Run)</option>
                <option value="splunk_hec">Splunk HEC Replay (sentinelx_sim index)</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="sim-account">Test Account (Benign Only)</label>
              <input
                id="sim-account"
                className="input mono"
                value={testAccount}
                onChange={(e) => setTestAccount(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="field-label" htmlFor="sim-host">Lab Source Host</label>
              <input
                id="sim-host"
                className="input mono"
                value={sourceHost}
                onChange={(e) => setSourceHost(e.target.value)}
                required
              />
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 14 }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <input
                type="checkbox"
                checked={confirmExec}
                onChange={(e) => setConfirmExec(e.target.checked)}
              />
              <span>I confirm this is a controlled, benign simulation in an authorized lab.</span>
            </label>
            {executionMode === "splunk_hec" && (
              <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <input
                  type="checkbox"
                  checked={confirmExt}
                  onChange={(e) => setConfirmExt(e.target.checked)}
                />
                <span>I confirm shipping synthetic events to the configured external Splunk HEC target.</span>
              </label>
            )}
            {selected.linked_test_id && (
              <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <input
                  type="checkbox"
                  checked={runValidation}
                  onChange={(e) => setRunValidation(e.target.checked)}
                />
                <span>Also execute linked validation test ({selected.linked_test_id}).</span>
              </label>
            )}
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="submit" className="btn btn-primary">
              Execute Safe Simulation
            </button>
            <button type="button" className="btn" onClick={() => setSelected(null)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {!loading && (
        <>
          <div className="card" style={{ marginBottom: 18 }}>
            <h2 className="card-title">Approved Scenario Catalog</h2>
            {scenarios.length === 0 ? (
              <EmptyState
                title="No Simulation Scenarios Seeded"
                description="Click 'Seed Safe Scenarios' to load Windows 4625, Sysmon, PowerShell, and Linux SSH scenarios."
              />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Name</th>
                      <th>Platform</th>
                      <th>Category</th>
                      <th>MITRE</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scenarios.map((sc) => (
                      <tr key={sc.scenario_id}>
                        <td className="mono">{sc.scenario_id}</td>
                        <td>{sc.name}</td>
                        <td>{sc.platform}</td>
                        <td className="mono">{sc.category}</td>
                        <td className="mono">{sc.mitre_technique || "N/A"}</td>
                        <td>
                          {canRun && (
                            <button
                              type="button"
                              className="btn"
                              onClick={() => setSelected(sc)}
                            >
                              Configure & Run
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

          <div className="card">
            <h2 className="card-title">Simulation Execution History</h2>
            {runs.length === 0 ? (
              <EmptyState
                title="No Simulations Executed"
                description="Run a scenario above to generate clearly tagged synthetic telemetry."
              />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Run ID</th>
                      <th>Scenario</th>
                      <th>Tag</th>
                      <th>Mode</th>
                      <th>Events</th>
                      <th>Status</th>
                      <th>Linked Validation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.map((r) => (
                      <tr key={r.run_id}>
                        <td className="mono">{r.run_id}</td>
                        <td className="mono">{r.scenario_id}</td>
                        <td><StatusBadge value={r.is_simulated ? "SIMULATED" : "REAL"} /></td>
                        <td className="mono">{r.execution_mode}</td>
                        <td>{r.event_count}</td>
                        <td><StatusBadge value={r.status} /></td>
                        <td className="mono">{r.linked_validation_run_id ?? "None"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};
