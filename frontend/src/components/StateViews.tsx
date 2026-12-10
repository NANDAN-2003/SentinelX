import React from "react";

export const LoadingState: React.FC<{ message?: string }> = ({ message = "Loading..." }) => (
  <div className="card" role="status" aria-live="polite">
    <p style={{ margin: 0, color: "var(--text-secondary)" }}>{message}</p>
  </div>
);

export const ErrorAlert: React.FC<{ message: string; onRetry?: () => void }> = ({
  message,
  onRetry,
}) => (
  <div className="alert alert-error" role="alert">
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
      <span>{message}</span>
      {onRetry && (
        <button type="button" className="btn" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  </div>
);

export const EmptyState: React.FC<{ title: string; description: string }> = ({
  title,
  description,
}) => (
  <div className="empty-state">
    <p style={{ margin: "0 0 6px", fontWeight: 600, color: "var(--text-primary)" }}>{title}</p>
    <p style={{ margin: 0 }}>{description}</p>
  </div>
);
