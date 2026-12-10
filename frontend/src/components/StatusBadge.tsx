import React from "react";

interface StatusBadgeProps {
  value: string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ value }) => {
  const normalized = value.trim();
  const lower = normalized.toLowerCase();
  let cls = "badge-muted";
  if (["pass", "connected", "enabled", "approved", "low", "resolved", "closed"].includes(lower)) {
    cls = "badge-pass";
  } else if (
    ["fail", "critical", "high", "unreachable", "auth_failed", "rejected", "blocked"].includes(lower)
  ) {
    cls = "badge-fail";
  } else if (
    [
      "medium",
      "pending_approval",
      "data_unavailable",
      "splunk_unreachable",
      "execution_error",
      "misconfigured",
      "investigating",
      "contained",
    ].includes(lower)
  ) {
    cls = "badge-warn";
  } else if (["new", "simulated", "simulated_executed", "completed"].includes(lower)) {
    cls = "badge-info";
  }
  return <span className={`badge ${cls}`}>{normalized}</span>;
};
