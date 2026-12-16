import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import AppShell from './components/AppShell';
import ProtectedRoute from './components/ProtectedRoute';
import { AuthProvider } from './context/AuthContext';
import AgentOrchestratorPage from './pages/AgentOrchestratorPage';
import IncidentsResponsePage from './pages/IncidentsResponsePage';
import LoginPage from './pages/LoginPage';
import ModelEvaluationPage from './pages/ModelEvaluationPage';
import ModelHistoryComparisonPage from './pages/ModelHistoryComparisonPage';
import NetworkMonitoringPage from './pages/NetworkMonitoringPage';
import OverviewDashboardPage from './pages/OverviewDashboardPage';
import RegisterPage from './pages/RegisterPage';
import ReportsFeedbackPage from './pages/ReportsFeedbackPage';
import ThreatDetectionPage from './pages/ThreatDetectionPage';

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          <Route element={<ProtectedRoute />}>
            <Route element={<AppShell />}>
              <Route path="/" element={<OverviewDashboardPage />} />
              <Route path="/monitoring" element={<NetworkMonitoringPage />} />
              <Route path="/detections" element={<ThreatDetectionPage />} />
              <Route path="/orchestrator" element={<AgentOrchestratorPage />} />
              <Route path="/incidents" element={<IncidentsResponsePage />} />
              <Route path="/evaluation" element={<ModelEvaluationPage />} />
              <Route path="/model-history" element={<ModelHistoryComparisonPage />} />
              <Route path="/reports" element={<ReportsFeedbackPage />} />
            </Route>
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
