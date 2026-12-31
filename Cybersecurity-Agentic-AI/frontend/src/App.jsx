import { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import AppShell from './components/AppShell';
import ProtectedRoute from './components/ProtectedRoute';
import { AuthProvider } from './context/AuthContext';

const AgentOrchestratorPage = lazy(() => import('./pages/AgentOrchestratorPage'));
const ChatbotAssistantPage = lazy(() => import('./pages/ChatbotAssistantPage'));
const IncidentsResponsePage = lazy(() => import('./pages/IncidentsResponsePage'));
const LoginPage = lazy(() => import('./pages/LoginPage'));
const ModelEvaluationPage = lazy(() => import('./pages/ModelEvaluationPage'));
const ModelHistoryComparisonPage = lazy(() => import('./pages/ModelHistoryComparisonPage'));
const NetworkMonitoringPage = lazy(() => import('./pages/NetworkMonitoringPage'));
const OverviewDashboardPage = lazy(() => import('./pages/OverviewDashboardPage'));
const RegisterPage = lazy(() => import('./pages/RegisterPage'));
const ReportsFeedbackPage = lazy(() => import('./pages/ReportsFeedbackPage'));
const ThreatDetectionPage = lazy(() => import('./pages/ThreatDetectionPage'));
const UserManagementPage = lazy(() => import('./pages/UserManagementPage'));

function RouteLoadingFallback() {
  return (
    <div className="panel" role="status" aria-live="polite">
      <p className="panel-desc" style={{ marginBottom: 0 }}>
        Loading module...
      </p>
    </div>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Suspense fallback={<RouteLoadingFallback />}>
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
                <Route path="/assistant" element={<ChatbotAssistantPage />} />
                <Route path="/evaluation" element={<ModelEvaluationPage />} />
                <Route path="/model-history" element={<ModelHistoryComparisonPage />} />
                <Route path="/reports" element={<ReportsFeedbackPage />} />
                <Route path="/users" element={<UserManagementPage />} />
              </Route>
            </Route>

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </BrowserRouter>
    </AuthProvider>
  );
}
