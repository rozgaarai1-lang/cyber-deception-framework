import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider, useAuth } from "@/hooks/useAuth";
import { AppShell } from "@/components/layout/AppShell";
import { LoginPage } from "@/pages/LoginPage";
import { AlertsPage } from "@/pages/AlertsPage";
import { AlertDetailPage } from "@/pages/AlertDetailPage";
import { IncidentsPage } from "@/pages/IncidentsPage";
import { IncidentDetailPage } from "@/pages/IncidentDetailPage";
import { AttackersPage } from "@/pages/AttackersPage";
import { AttackerDetailPage } from "@/pages/AttackerDetailPage";
import { HoneypotsPage } from "@/pages/HoneypotsPage";
import { HoneypotDetailPage } from "@/pages/HoneypotDetailPage";
import { ContainmentPage } from "@/pages/ContainmentPage";
import { SimulationsPage } from "@/pages/SimulationsPage";
import { SimulationDetailPage } from "@/pages/SimulationDetailPage";
import { SIEMPage } from "@/pages/SIEMPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { DashboardPage } from "@/pages/DashboardPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      refetchOnWindowFocus: false,
    },
  },
});

function ProtectedRoute() {
  const { isAuthenticated } = useAuth();
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  return <AppShell />;
}

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route element={<ProtectedRoute />}>
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/alerts" element={<AlertsPage />} />
              <Route path="/alerts/:id" element={<AlertDetailPage />} />
              <Route path="/incidents" element={<IncidentsPage />} />
              <Route path="/incidents/:id" element={<IncidentDetailPage />} />
              <Route path="/attackers" element={<AttackersPage />} />
              <Route path="/attackers/:id" element={<AttackerDetailPage />} />
              <Route path="/honeypots" element={<HoneypotsPage />} />
              <Route path="/honeypots/:id" element={<HoneypotDetailPage />} />
              <Route path="/containment" element={<ContainmentPage />} />
              <Route path="/simulations" element={<SimulationsPage />} />
              <Route path="/simulations/:id" element={<SimulationDetailPage />} />
              <Route path="/siem" element={<SIEMPage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
            </Route>
          </Routes>
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}

export default App;
