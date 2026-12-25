import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppLayout } from "./layouts/AppLayout";
import { AIProviderSettingsPage } from "./pages/AIProviderSettingsPage";
import { AlertsPage } from "./pages/AlertsPage";
import { DemoModePage } from "./pages/DemoModePage";
import { EventsPage } from "./pages/EventsPage";
import { HoneypotHealthPage } from "./pages/HoneypotHealthPage";
import { HoneytokensPage } from "./pages/HoneytokensPage";
import { IncidentInvestigationPage } from "./pages/IncidentInvestigationPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ThreatMemoryPage } from "./pages/ThreatMemoryPage";

export function App() {
  return (
    <BrowserRouter
      future={{
        v7_startTransition: true,
        v7_relativeSplatPath: true,
      }}
    >
      <Routes>
        <Route path="/" element={<AppLayout />}>
          <Route index element={<OverviewPage />} />
          <Route path="events" element={<EventsPage />} />
          <Route path="alerts" element={<AlertsPage />} />
          <Route path="incidents" element={<IncidentsPage />} />
          <Route path="incidents/:incidentId" element={<IncidentInvestigationPage />} />
          <Route path="attack-journey" element={<IncidentInvestigationPage />} />
          <Route path="attack-journey/:incidentId" element={<IncidentInvestigationPage />} />
          <Route path="honeytokens" element={<HoneytokensPage />} />
          <Route path="threat-memory" element={<ThreatMemoryPage />} />
          <Route path="honeypot-health" element={<HoneypotHealthPage />} />
          <Route path="demo" element={<DemoModePage />} />
          <Route path="ai-settings" element={<AIProviderSettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
