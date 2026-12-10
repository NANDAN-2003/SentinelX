import React, { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import { EmptyState, ErrorAlert, LoadingState } from "../components/StateViews";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type { TestCase, TestRun, ValidationSummary } from "../types/api";

export const ValidationsPage: React.FC = () => {
  const { user } = useAuth();
  const canSeed = user?.role === "admin" || user?.role === "detection_engineer";
  const canRun = user?.role !== "viewer";

  const [cases, setCases] = useState<TestCase[]>([]);
  const [runs, setRuns] = useState<TestRun[]>([]);
  const [summary, setSummary] = useState<ValidationSummary | null>(null);
  const [selectedReport, setSelectedReport] = useState<string | null>(null);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [c, r, s] = await Promise.all([
        api.listTestCases(),
        api.listTestRuns(),
        api.validationSummary(),
      ]);
      setCases(c);
      setRuns(r);
      setSummary(s);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load validation data.");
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
      await api.seedValidationDefaults();
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to seed validation tests.");
    }
  };

  const handleRun = async (testId: string) => {
    setRunningId(testId);
    setError(null);
    try {
      await api.runTestCase(testId);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to execute validation test.");
    } finally {
      setRunningId(null);
    }
  };

  const handleViewReport = async (runId: string) => {
    setError(null);
    try {
      const md = await api.getValidationReport(runId);
      setSelectedReport(md);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load report.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Detection Validation Engine</h1>
          <p className="page-subtitle">
            Evaluate positive, negative, threshold, and boundary tests with explicit outcome states
          </p>
        </div>
        {canSeed && (
          <button type="button" className="btn btn-primary" onClick={() => void handleSeed()}>
            Seed SENTINELX-WIN-001 Tests
          </button>
        )}
      </div>

      {error && <ErrorAlert message={error} />}
      {loading && <LoadingState message="Loading validation engine..." />}

      {!loading && summary && (
        <div className="grid-kpi">
          <div className="card">
            <div className="kpi-label">Test Cases</div>
            <div className="kpi-value">{summary.total_test_cases}</div>
          </div>
          <div className="card">
            <div className="kpi-label">Total Runs</div>
            <div className="kpi-value">{summary.total_runs}</div>
          </div>
          <div className="card">
            <div className="kpi-label">Pass / Fail</div>
            <div className="kpi-value">{summary.pass_count} / {summary.fail_count}</div>
            <div className="kpi-sub">{summary.pass_rate_percent}% pass rate</div>
          </div>
          <div className="card">
            <div className="kpi-label">Unavailable / Unreachable / Errors</div>
            <div className="kpi-value">
              {summary.data_unavailable_count} / {summary.splunk_unreachable_count} / {summary.execution_error_count}
            </div>
          </div>
        </div>
      )}

      {!loading && (
        <>
          <div className="card" style={{ marginBottom: 18 }}>
            <h2 className="card-title">Validation Test Cases</h2>
            {cases.length === 0 ? (
              <EmptyState
                title="No Test Cases Defined"
                description="Sync detections first, then click 'Seed SENTINELX-WIN-001 Tests' to create positive, negative, and boundary tests."
              />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Test ID</th>
                      <th>Detection</th>
                      <th>Type</th>
                      <th>Expected Outcome</th>
                      <th>Scenario</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {cases.map((tc) => (
                      <tr key={tc.test_id}>
                        <td className="mono">{tc.test_id}</td>
                        <td className="mono">{tc.detection_id}</td>
                        <td>{tc.test_type}</td>
                        <td className="mono">{tc.expected_alert_outcome}</td>
                        <td>{tc.scenario_description}</td>
                        <td>
                          {canRun && (
                            <button
                              type="button"
                              className="btn"
                              disabled={runningId === tc.test_id}
                              onClick={() => void handleRun(tc.test_id)}
                            >
                              {runningId === tc.test_id ? "Running..." : "Execute"}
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
            <h2 className="card-title">Execution History</h2>
            {runs.length === 0 ? (
              <EmptyState
                title="No Executions Recorded"
                description="Execute a test case above to record observed outcomes, evidence, and detection latency."
              />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Run ID</th>
                      <th>Test ID</th>
                      <th>Status</th>
                      <th>Observed</th>
                      <th>Matches</th>
                      <th>Latency (s)</th>
                      <th>Actual Behavior / Failure</th>
                      <th>Report</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.map((r) => (
                      <tr key={r.run_id}>
                        <td className="mono">{r.run_id}</td>
                        <td className="mono">{r.test_id}</td>
                        <td><StatusBadge value={r.status} /></td>
                        <td className="mono">{r.observed_alert_outcome}</td>
                        <td>{r.matched_count}</td>
                        <td className="mono">
                          {r.detection_latency_seconds !== null ? r.detection_latency_seconds : "N/A"}
                        </td>
                        <td>{r.failure_reason ?? r.actual_behavior}</td>
                        <td>
                          <button
                            type="button"
                            className="btn"
                            onClick={() => void handleViewReport(r.run_id)}
                          >
                            Report
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {selectedReport && (
        <div className="card" style={{ marginTop: 18 }}>
          <div className="page-header" style={{ marginBottom: 8 }}>
            <h2 className="card-title" style={{ margin: 0 }}>Markdown Validation Report</h2>
            <button type="button" className="btn" onClick={() => setSelectedReport(null)}>
              Close
            </button>
          </div>
          <pre className="code-block">{selectedReport}</pre>
        </div>
      )}
    </div>
  );
};
