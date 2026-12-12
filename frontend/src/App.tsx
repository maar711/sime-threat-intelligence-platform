import { useEffect, useState } from 'react';
import { Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom';

import Layout from './components/Layout';
import AiModelPage from './pages/AiModelPage';
import AlertsPage from './pages/AlertsPage';
import AnomaliesPage from './pages/AnomaliesPage';
import AuditPage from './pages/AuditPage';
import ConnectorPage from './pages/ConnectorPage';
import CtiPage from './pages/CtiPage';
import DashboardPage from './pages/DashboardPage';
import EventsPage from './pages/EventsPage';
import IncidentDetailPage from './pages/IncidentDetailPage';
import IncidentsPage from './pages/IncidentsPage';
import IngestPage from './pages/IngestPage';
import LoginPage from './pages/LoginPage';
import MitrePage from './pages/MitrePage';
import HuntPage from './pages/HuntPage';
import UsersPage from './pages/UsersPage';
import { getToken } from './lib/api';

function Protected({ children }: { children: JSX.Element }) {
  const location = useLocation();
  if (!getToken()) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return children;
}

export default function App() {
  const [sessionVersion, setSessionVersion] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    const handler = () => {
      setSessionVersion((value) => value + 1);
      navigate('/login', { replace: true });
    };
    window.addEventListener('p2:auth-expired', handler);
    return () => window.removeEventListener('p2:auth-expired', handler);
  }, [navigate]);

  return (
    <Routes key={sessionVersion}>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <Protected>
            <Layout />
          </Protected>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
        <Route path="/events" element={<EventsPage />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/ingest" element={<IngestPage />} />
        <Route path="/mitre" element={<MitrePage />} />
        <Route path="/cti" element={<CtiPage />} />
        <Route path="/anomalies" element={<AnomaliesPage />} />
        <Route path="/ai" element={<AiModelPage />} />
        <Route path="/hunt" element={<HuntPage />} />
        <Route path="/connector" element={<ConnectorPage />} />
        <Route path="/users" element={<UsersPage />} />
        <Route path="/audit" element={<AuditPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
