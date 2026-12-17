import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { HighlightText } from "../components/HighlightText";
import { StatusBadge } from "../components/StatusBadge";
import { AuthProvider } from "../context/AuthContext";
import { DashboardPage } from "../pages/DashboardPage";
import { formatSplunkEvent } from "../utils/splunkEventFormatter";

describe("SentinelX Frontend", () => {
  beforeEach(() => {
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it("renders StatusBadge with semantic classes", () => {
    const { rerender } = render(<StatusBadge value="PASS" />);
    expect(screen.getByText("PASS")).toHaveClass("badge-pass");

    rerender(<StatusBadge value="DATA_UNAVAILABLE" />);
    expect(screen.getByText("DATA_UNAVAILABLE")).toHaveClass("badge-warn");

    rerender(<StatusBadge value="FAIL" />);
    expect(screen.getByText("FAIL")).toHaveClass("badge-fail");

    rerender(<StatusBadge value="ready" />);
    expect(screen.getByText("ready")).toHaveClass("badge-pass");

    rerender(<StatusBadge value="not_ready" />);
    expect(screen.getByText("not_ready")).toHaveClass("badge-fail");

    rerender(<StatusBadge value="warnings" />);
    expect(screen.getByText("warnings")).toHaveClass("badge-warn");
  });

  it("shows LoginPage when unauthenticated", async () => {
    render(
      <MemoryRouter>
        <AuthProvider>
          <App />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByRole("button", { name: /sign in/i })).toBeInTheDocument();
  });

  it("renders real dashboard empty state and toggles clearly labeled Demo Mode", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/v1/dashboard/demo")) {
        return new Response(
          JSON.stringify({
            is_demo_mode: true,
            total_detections: 4,
            enabled_detections: 3,
            disabled_detections: 1,
            validation_summary: {
              total_test_cases: 6,
              total_runs: 10,
              pass_count: 8,
              fail_count: 1,
              data_unavailable_count: 1,
              splunk_unreachable_count: 0,
              execution_error_count: 0,
              pass_rate_percent: 80,
            },
            validation_fail_rate_percent: 10,
            open_incidents: 2,
            total_incidents: 3,
            incident_severity_distribution: { low: 0, medium: 1, high: 2, critical: 0 },
            mitre_covered_techniques_count: 3,
            pending_response_approvals: 1,
            splunk_health: {
              status: "connected",
              configured: true,
              base_url: "https://demo-splunk.local:8089",
              verify_tls: true,
              default_index: "main",
              splunk_version: "9.3.1",
              server_name: "demo-splunk",
              index_accessible: true,
              latency_ms: 15,
              message: "DEMO MODE",
            },
            splunk_alerts_available: true,
            recent_alerts: [],
            recent_validation_runs: [],
            recent_simulation_runs: [],
            recent_incidents: [],
            activity_over_time: [],
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          is_demo_mode: false,
          total_detections: 0,
          enabled_detections: 0,
          disabled_detections: 0,
          validation_summary: {
            total_test_cases: 0,
            total_runs: 0,
            pass_count: 0,
            fail_count: 0,
            data_unavailable_count: 0,
            splunk_unreachable_count: 0,
            execution_error_count: 0,
            pass_rate_percent: 0,
          },
          validation_fail_rate_percent: 0,
          open_incidents: 0,
          total_incidents: 0,
          incident_severity_distribution: { low: 0, medium: 0, high: 0, critical: 0 },
          mitre_covered_techniques_count: 0,
          pending_response_approvals: 0,
          splunk_health: {
            status: "misconfigured",
            configured: false,
            base_url: "",
            verify_tls: true,
            default_index: "main",
            splunk_version: null,
            server_name: null,
            index_accessible: null,
            latency_ms: null,
            message: "SPLUNK_TOKEN is required",
          },
          splunk_alerts_available: false,
          recent_alerts: [],
          recent_validation_runs: [],
          recent_simulation_runs: [],
          recent_incidents: [],
          activity_over_time: [],
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <MemoryRouter>
        <AuthProvider>
          <DashboardPage />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("No Incidents Recorded")).toBeInTheDocument();
    expect(screen.queryByText(/DEMO MODE ACTIVE/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /preview demo mode/i }));

    await waitFor(() => {
      expect(screen.getByText(/DEMO MODE ACTIVE:/i)).toBeInTheDocument();
    });
  });

  it("formats raw Windows Event 4625 into a human-readable summary", () => {
    const formatted = formatSplunkEvent({
      _time: "2026-12-15T05:30:00Z",
      host: "DESKTOP-01LOC5F",
      EventCode: "4625",
      TargetUserName: "SentinelX_Test",
      Source_Network_Address: "::1",
      Logon_Type: "2",
      _raw: "12/15/2026\nLogName=Security\nAn account failed to log on.\nFailure Reason: Unknown user name or bad password.",
    });

    expect(formatted.title).toBe("Failed Windows Logon Attempt (Event 4625)");
    expect(formatted.headline).toBe("An account failed to log on.");
    expect(formatted.details).toEqual(
      expect.arrayContaining([
        { label: "Account", value: "SentinelX_Test" },
        { label: "Source IP", value: "::1" },
        { label: "Logon Type", value: "2 (Interactive (Console))" },
        { label: "Reason", value: "Unknown user name or bad password." },
      ])
    );
  });

  it("highlights typed keywords safely inside log text", () => {
    render(
      <HighlightText
        text="Failed logon for SentinelX_Test (ip=10.0.0.1)"
        query="sentinelx_test"
      />
    );
    const mark = screen.getByText("SentinelX_Test");
    expect(mark.tagName).toBe("MARK");
    expect(mark).toHaveClass("search-highlight");
  });
});
