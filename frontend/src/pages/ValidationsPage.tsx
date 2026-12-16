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
  const [showCreate, setShowCreate] = useState(false);
  const [newCase, setNewCase] = useState({
    test_id: "",
    detection_id: "SENTINELX-WIN-001",
    test_type: "positive",
    scenario_description: "",
    prerequisite_spl: "",
    min_prerequisite_events: 1,
    expected_behavior: "",
    expected_alert_outcome: "should_trigger",
    min_matches: 1,
    earliest_time: "-15m",
    latest_time: "now",
  });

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

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createTestCase({
        ...newCase,
        prerequisite_spl: newCase.prerequisite_spl.trim() || null,
        max_matches: newCase.expected_alert_outcome === "should_not_trigger" ? 0 : null,
      });
      setShowCreate(false);
      setNewCase({
        test_id: "",
        detection_id: "SENTINELX-WIN-001",
        test_type: "positive",
        scenario_description: "",
        prerequisite_spl: "",
        min_prerequisite_events: 1,
        expected_behavior: "",
        expected_alert_outcome: "should_trigger",
        min_matches: 1,
        earliest_time: "-15m",
        latest_time: "now",
      });
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create test case.");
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
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" className="btn" onClick={() => setShowCreate((prev) => !prev)}>
              {showCreate ? "Cancel" : "New Test Case"}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => void handleSeed()}>
              Seed Default Tests
            </button>
          </div>
        )}
      </div>

      {error && <ErrorAlert message={error} />}

      {showCreate && canSeed && (
        <form className="card" style={{ marginBottom: 16 }} onSubmit={handleCreateCase}>
          <h2 className="card-title">Create Validation Test Case</h2>
          <div className="form-grid">
            <div>
              <label className="field-label" htmlFor="tc-id">Test ID</label>
              <input
                id="tc-id"
                className="input mono"
                placeholder="TEST-WIN-001-CUSTOM"
                value={newCase.test_id}
                onChange={(e) => setNewCase({ ...newCase, test_id: e.target.value.toUpperCase() })}
                required
              />
            </div>
            <div>
              <label className="field-label" htmlFor="tc-det">Detection ID</label>
              <input
                id="tc-det"
                className="input mono"
                value={newCase.detection_id}
                onChange={(e) => setNewCase({ ...newCase, detection_id: e.target.value.toUpperCase() })}
                required
              />
            </div>
            <div>
              <label className="field-label" htmlFor="tc-type">Test Type</label>
              <select
                id="tc-type"
                className="select"
                value={newCase.test_type}
                onChange={(e) => setNewCase({ ...newCase, test_type: e.target.value })}
              >
                <option value="positive">positive</option>
                <option value="negative">negative</option>
                <option value="threshold">threshold</option>
                <option value="boundary">boundary</option>
                <option value="regression">regression</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="tc-outcome">Expected Alert Outcome</label>
              <select
                id="tc-outcome"
                className="select"
                value={newCase.expected_alert_outcome}
                onChange={(e) =>
                  setNewCase({
                    ...newCase,
                    expected_alert_outcome: e.target.value,
                    min_matches: e.target.value === "should_not_trigger" ? 0 : 1,
                  })
                }
              >
                <option value="should_trigger">should_trigger</option>
                <option value="should_not_trigger">should_not_trigger</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="tc-earliest">Earliest Time</label>
              <input
                id="tc-earliest"
                className="input mono"
                value={newCase.earliest_time}
                onChange={(e) => setNewCase({ ...newCase, earliest_time: e.target.value })}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="tc-min-prereq">Min Prerequisite Events</label>
              <input
                id="tc-min-prereq"
                type="number"
                min={0}
                className="input"
                value={newCase.min_prerequisite_events}
                onChange={(e) =>
                  setNewCase({ ...newCase, min_prerequisite_events: Number(e.target.value) })
                }
              />
            </div>
          </div>
          <div style={{ marginBottom: 10 }}>
            <label className="field-label" htmlFor="tc-scenario">Scenario Description</label>
            <input
              id="tc-scenario"
              className="input"
              value={newCase.scenario_description}
              onChange={(e) => setNewCase({ ...newCase, scenario_description: e.target.value })}
              required
            />
          </div>
          <div style={{ marginBottom: 10 }}>
            <label className="field-label" htmlFor="tc-expected">Expected Behavior</label>
            <input
              id="tc-expected"
              className="input"
              value={newCase.expected_behavior}
              onChange={(e) => setNewCase({ ...newCase, expected_behavior: e.target.value })}
              required
            />
          </div>
          <div style={{ marginBottom: 12 }}>
            <label className="field-label" htmlFor="tc-prereq-spl">Prerequisite SPL (Optional)</label>
            <input
              id="tc-prereq-spl"
              className="input mono"
              placeholder='index=* source="WinEventLog:Security" EventCode=4625 | stats count'
              value={newCase.prerequisite_spl}
              onChange={(e) => setNewCase({ ...newCase, prerequisite_spl: e.target.value })}
            />
          </div>
          <button type="submit" className="btn btn-primary">
            Save Test Case
          </button>
        </form>
      )}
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
