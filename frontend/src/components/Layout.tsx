import React from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  CheckCircle2,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Settings,
  Shield,
  ShieldAlert,
  Target,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/detections", label: "Detections", icon: Shield },
  { to: "/validations", label: "Validation Engine", icon: CheckCircle2 },
  { to: "/simulations", label: "Simulations", icon: FlaskConical },
  { to: "/incidents", label: "Incidents", icon: ShieldAlert },
  { to: "/mitre", label: "MITRE ATT&CK", icon: Target },
  { to: "/settings", label: "Splunk & Audit", icon: Settings },
];

export const Layout: React.FC = () => {
  const { user, logout } = useAuth();

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Primary Navigation">
        <div className="brand">
          <Activity size={22} color="var(--accent-primary)" aria-hidden="true" />
          <div>
            <div className="brand-title">SentinelX</div>
            <div className="brand-sub">SOC Engineering Platform</div>
          </div>
        </div>

        <nav className="nav-list">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
            >
              <Icon size={16} aria-hidden="true" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 12 }}>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 8 }}>
            Signed in as <strong style={{ color: "var(--text-primary)" }}>{user?.username}</strong>{" "}
            <span className="mono">({user?.role})</span>
          </div>
          <button type="button" className="btn" style={{ width: "100%" }} onClick={logout}>
            <LogOut size={15} aria-hidden="true" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <span style={{ color: "var(--text-secondary)", fontSize: 13 }}>
            Splunk-Powered Detection Lifecycle, Validation & Investigation
          </span>
          <span className="badge badge-info">SIEM: Splunk Enterprise</span>
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
