import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { LoadingState } from "./components/StateViews";
import { useAuth } from "./context/AuthContext";
import { DashboardPage } from "./pages/DashboardPage";
import { DetectionsPage } from "./pages/DetectionsPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { LoginPage } from "./pages/LoginPage";
import { MitrePage } from "./pages/MitrePage";
import { SettingsPage } from "./pages/SettingsPage";
import { SimulationsPage } from "./pages/SimulationsPage";
import { ValidationsPage } from "./pages/ValidationsPage";

export const App: React.FC = () => {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div style={{ padding: 24 }}>
        <LoadingState message="Checking authentication..." />
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/detections" element={<DetectionsPage />} />
        <Route path="/validations" element={<ValidationsPage />} />
        <Route path="/simulations" element={<SimulationsPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/mitre" element={<MitrePage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
};

export default App;
