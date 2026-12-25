import { useCallback, useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import {
  Activity,
  Bell,
  Fingerprint,
  GitBranch,
  KeyRound,
  LayoutDashboard,
  List,
  Menu,
  Settings2,
  ShieldAlert,
  Store,
  X,
} from "lucide-react";
import { listSensorsHealth } from "../api/sensors";
import { getBackendHealth } from "../api/summary";

interface NavItem {
  to: string;
  label: string;
  icon: typeof LayoutDashboard;
  end?: boolean;
}

interface NavGroup {
  heading: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    heading: "Monitoring",
    items: [
      { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
      { to: "/events", label: "Events", icon: List },
      { to: "/alerts", label: "Alerts", icon: Bell },
      { to: "/honeypot-health", label: "Honeypot Health", icon: Activity },
    ],
  },
  {
    heading: "Investigation",
    items: [
      { to: "/incidents", label: "Incidents", icon: ShieldAlert },
      { to: "/attack-journey", label: "Attack Journey", icon: GitBranch },
      { to: "/threat-memory", label: "Threat Memory", icon: Fingerprint },
      { to: "/honeytokens", label: "Honeytokens", icon: KeyRound },
    ],
  },
  {
    heading: "Environment",
    items: [
      { to: "/demo", label: "Attack Simulation Lab", icon: Store },
      { to: "/ai-settings", label: "AI Providers", icon: Settings2 },
    ],
  },
];

type SystemHealthState = "checking" | "operational" | "degraded" | "offline";

function resolvePageTitle(pathname: string): string {
  if (pathname === "/") return "Overview";
  if (pathname.startsWith("/events")) return "Events Explorer";
  if (pathname.startsWith("/alerts")) return "Alerts Management";
  if (pathname.startsWith("/incidents/")) return "Incident Investigation";
  if (pathname.startsWith("/incidents")) return "Incidents";
  if (pathname.startsWith("/attack-journey")) return "Attack Journey";
  if (pathname.startsWith("/honeytokens")) return "Honeytokens";
  if (pathname.startsWith("/threat-memory")) return "Threat Memory";
  if (pathname.startsWith("/honeypot-health")) return "Honeypot Health";
  if (pathname.startsWith("/demo")) return "Attack Simulation Lab";
  if (pathname.startsWith("/ai-settings")) return "AI Provider Settings";
  return "HoneyTrace";
}

export function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [systemHealth, setSystemHealth] = useState<SystemHealthState>("checking");
  const [sensorSummary, setSensorSummary] = useState<string>("");
  const location = useLocation();
  const title = resolvePageTitle(location.pathname);

  const pollHealth = useCallback(async (signal?: AbortSignal) => {
    try {
      const [backend, sensors] = await Promise.all([
        getBackendHealth(signal),
        listSensorsHealth(signal),
      ]);
      const online = sensors.filter((s) => s.status === "online").length;
      const total = sensors.length;
      setSensorSummary(`${online}/${total} SENSORS`);
      if (backend.status === "ok" && total > 0 && online === total) {
        setSystemHealth("operational");
      } else if (backend.status === "ok") {
        setSystemHealth("degraded");
      } else {
        setSystemHealth("degraded");
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      setSystemHealth("offline");
      setSensorSummary("");
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void pollHealth(controller.signal);
    const interval = window.setInterval(() => {
      void pollHealth();
    }, 30000);
    return () => {
      controller.abort();
      window.clearInterval(interval);
    };
  }, [pollHealth]);

  const statusLabel =
    systemHealth === "checking"
      ? "CHECKING"
      : systemHealth === "operational"
      ? `OPERATIONAL${sensorSummary ? ` · ${sensorSummary}` : ""}`
      : systemHealth === "degraded"
      ? `DEGRADED${sensorSummary ? ` · ${sensorSummary}` : ""}`
      : "OFFLINE";

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? "open" : ""}`} aria-label="Main navigation">
        <div className="sidebar-brand">
          <div className="brand-mark">HT</div>
          <div>
            <div className="brand-title">HoneyTrace</div>
            <div className="brand-subtitle">SOC Console</div>
          </div>
          <button
            type="button"
            className="icon-btn mobile-only"
            aria-label="Close navigation"
            onClick={() => setSidebarOpen(false)}
          >
            <X size={16} />
          </button>
        </div>

        <nav className="sidebar-nav">
          {NAV_GROUPS.map((group) => (
            <div key={group.heading} className="nav-group">
              <div className="nav-group-label">{group.heading}</div>
              {group.items.map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  onClick={() => setSidebarOpen(false)}
                  className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
                >
                  <Icon size={15} strokeWidth={1.75} />
                  <span>{label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <span className="proxy-note mono">/api → 127.0.0.1:8003</span>
        </div>
      </aside>

      {sidebarOpen && (
        <div
          className="sidebar-backdrop mobile-only"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      <div className="main-column">
        <header className="top-header">
          <div className="header-left">
            <button
              type="button"
              className="icon-btn mobile-only"
              aria-label="Open navigation"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu size={18} />
            </button>
            <div className="breadcrumb-title">
              <span className="breadcrumb-root mono">HONEYTRACE</span>
              <span className="breadcrumb-sep">/</span>
              <h1 className="page-title">{title}</h1>
            </div>
          </div>
          <div className="header-right">
            <span
              className={`status-indicator status-state-${systemHealth} mono`}
              title="Live backend and sensor status from /health and /api/v1/sensors/health"
            >
              <span className={`status-dot dot-${systemHealth}`} aria-hidden="true" />
              {statusLabel}
            </span>
          </div>
        </header>

        <main className="main-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
