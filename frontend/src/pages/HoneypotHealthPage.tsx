import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Database,
  Globe,
  Info,
  RefreshCw,
  ServerCrash,
  ShieldQuestion,
  Terminal,
  Wifi,
  WifiOff,
} from "lucide-react";
import { listSensorsHealth } from "../api/sensors";
import { EmptyState, ErrorState, LoadingState } from "../components/StateFeedback";
import type { SensorHealthResponse, SensorProtocol, SensorStatus } from "../types/sensor";

const AUTO_REFRESH_INTERVAL_MS = 10_000;

function formatRelativeTime(iso: string | null, nowMs: number): string {
  if (!iso) {
    return "Never";
  }
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) {
    return "Invalid timestamp";
  }
  const diffSec = Math.max(0, Math.round((nowMs - ts) / 1000));
  if (diffSec < 5) {
    return "Just now";
  }
  if (diffSec < 60) {
    return `${diffSec}s ago`;
  }
  const mins = Math.floor(diffSec / 60);
  const remSec = diffSec % 60;
  if (mins < 60) {
    return remSec > 0 ? `${mins}m ${remSec}s ago` : `${mins}m ago`;
  }
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hrs < 24) {
    return remMins > 0 ? `${hrs}h ${remMins}m ago` : `${hrs}h ago`;
  }
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function formatLocalizedTimestamp(iso: string | null): string {
  if (!iso) {
    return "Not recorded";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return "Invalid timestamp";
  }
  return date.toLocaleString();
}

function getProtocolIcon(protocol: SensorProtocol) {
  switch (protocol) {
    case "http":
      return <Globe size={18} aria-hidden="true" />;
    case "ssh":
      return <Terminal size={18} aria-hidden="true" />;
    case "database":
      return <Database size={18} aria-hidden="true" />;
    default:
      return <Activity size={18} aria-hidden="true" />;
  }
}

function getStatusMeta(status: SensorStatus): {
  label: string;
  className: string;
  icon: JSX.Element;
} {
  switch (status) {
    case "online":
      return {
        label: "Online",
        className: "sensor-status-online",
        icon: <Wifi size={13} aria-hidden="true" />,
      };
    case "offline":
      return {
        label: "Offline",
        className: "sensor-status-offline",
        icon: <WifiOff size={13} aria-hidden="true" />,
      };
    case "unknown":
    default:
      return {
        label: "Unknown",
        className: "sensor-status-unknown",
        icon: <ShieldQuestion size={13} aria-hidden="true" />,
      };
  }
}

export function HoneypotHealthPage() {
  const [sensors, setSensors] = useState<SensorHealthResponse[] | null>(null);
  const [initialLoading, setInitialLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastRefreshedAt, setLastRefreshedAt] = useState<Date | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const activeControllerRef = useRef<AbortController | null>(null);
  const mountedRef = useRef(true);

  const fetchHealth = useCallback(async (force = false) => {
    if (!force && activeControllerRef.current !== null) {
      return;
    }
    if (force && activeControllerRef.current !== null) {
      activeControllerRef.current.abort();
      activeControllerRef.current = null;
    }

    const controller = new AbortController();
    activeControllerRef.current = controller;
    setIsRefreshing(true);

    try {
      const data = await listSensorsHealth(controller.signal);
      if (!mountedRef.current || activeControllerRef.current !== controller || controller.signal.aborted) {
        return;
      }
      setSensors(data);
      setError(null);
      const now = new Date();
      setLastRefreshedAt(now);
      setNowMs(now.getTime());
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      if (!mountedRef.current || activeControllerRef.current !== controller || controller.signal.aborted) {
        return;
      }
      setError(
        err instanceof Error
          ? err.message
          : "Unable to retrieve sensor health from the HoneyTrace API."
      );
    } finally {
      if (activeControllerRef.current === controller) {
        activeControllerRef.current = null;
        if (mountedRef.current) {
          setInitialLoading(false);
          setIsRefreshing(false);
        }
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void fetchHealth(true);

    const intervalId = window.setInterval(() => {
      if (!document.hidden) {
        void fetchHealth(false);
      }
    }, AUTO_REFRESH_INTERVAL_MS);

    const handleVisibilityChange = () => {
      if (!document.hidden) {
        void fetchHealth(false);
      }
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      mountedRef.current = false;
      window.clearInterval(intervalId);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      if (activeControllerRef.current !== null) {
        const current = activeControllerRef.current;
        activeControllerRef.current = null;
        current.abort();
      }
    };
  }, [fetchHealth]);

  const counts = useMemo(() => {
    const list = sensors ?? [];
    let online = 0;
    let offline = 0;
    let unknown = 0;
    let reportingForwarding = 0;
    let withForwardingFailures = 0;
    let unavailableForwarding = 0;
    for (const s of list) {
      if (s.status === "online") online += 1;
      else if (s.status === "offline") offline += 1;
      else unknown += 1;

      if (s.consecutive_forwarding_failures === null) {
        unavailableForwarding += 1;
      } else {
        reportingForwarding += 1;
        if (s.consecutive_forwarding_failures > 0) {
          withForwardingFailures += 1;
        }
      }
    }
    return {
      total: list.length,
      online,
      offline,
      unknown,
      reportingForwarding,
      withForwardingFailures,
      unavailableForwarding,
    };
  }, [sensors]);

  const offlineSensors = useMemo(
    () => (sensors ?? []).filter((s) => s.status === "offline"),
    [sensors]
  );

  const failingForwardSensors = useMemo(
    () =>
      (sensors ?? []).filter(
        (s) =>
          s.consecutive_forwarding_failures !== null &&
          s.consecutive_forwarding_failures > 0
      ),
    [sensors]
  );

  if (initialLoading && sensors === null) {
    return <LoadingState message="Loading honeypot sensor health telemetry..." />;
  }

  if (error && sensors === null) {
    return <ErrorState message={error} onRetry={() => void fetchHealth()} />;
  }

  return (
    <div className="page-stack">
      <section className="card sensor-page-header">
        <div>
          <h2>Honeypot Sensor Health</h2>
          <p className="muted-text">
            Real-time liveness and event-ingestion telemetry for registered HoneyTrace decoy
            sensors. Auto-refreshes every 10 seconds while this tab is visible.
          </p>
        </div>

        <div className="sensor-refresh-controls">
          <span className="muted-text sensor-last-refresh">
            Last refresh:{" "}
            <strong className="mono">
              {lastRefreshedAt ? lastRefreshedAt.toLocaleTimeString() : "Pending"}
            </strong>
          </span>
          <button
            type="button"
            className="btn-secondary sensor-refresh-btn"
            onClick={() => void fetchHealth()}
            disabled={isRefreshing}
          >
            <RefreshCw size={14} aria-hidden="true" />
            {isRefreshing ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </section>

      {error && sensors !== null && (
        <div className="notice-banner warning-banner" role="alert">
          <ServerCrash size={18} aria-hidden="true" />
          <div>
            <strong>Refresh Failed — Showing Last Known Sensor Data</strong>
            <p>{error}</p>
          </div>
        </div>
      )}

      {offlineSensors.length > 0 && (
        <div className="notice-banner sensor-offline-banner" role="alert">
          <AlertTriangle size={18} aria-hidden="true" />
          <div>
            <strong>
              {offlineSensors.length}{" "}
              {offlineSensors.length === 1 ? "Sensor Offline" : "Sensors Offline"}
            </strong>
            <p>
              No heartbeat received within the configured timeout for:{" "}
              <span className="mono">
                {offlineSensors.map((s) => `${s.sensor_name} (${s.sensor_id})`).join(", ")}
              </span>
              .
            </p>
          </div>
        </div>
      )}

      {failingForwardSensors.length > 0 && (
        <div className="notice-banner warning-banner" role="alert">
          <AlertTriangle size={18} aria-hidden="true" />
          <div>
            <strong>
              {failingForwardSensors.length}{" "}
              {failingForwardSensors.length === 1
                ? "Sensor Reporting Forwarding Failures"
                : "Sensors Reporting Forwarding Failures"}
            </strong>
            <p>
              Consecutive event-forwarding failures reported by:{" "}
              <span className="mono">
                {failingForwardSensors
                  .map(
                    (s) =>
                      `${s.sensor_name} (${s.consecutive_forwarding_failures})`
                  )
                  .join(", ")}
              </span>
              .
            </p>
          </div>
        </div>
      )}

      <div className="notice-banner info-banner">
        <Info size={18} aria-hidden="true" />
        <div>
          <strong>Heartbeat Liveness vs. Event Forwarding</strong>
          <p>
            A successful heartbeat confirms that the sensor process is alive and authenticating
            with HoneyTrace. It does <strong>not</strong> prove that event forwarding is working
            correctly—review both Heartbeat Health and Event Activity separately below.
          </p>
        </div>
      </div>

      <section className="sensor-summary-grid" aria-label="Sensor health summary">
        <div className="card sensor-stat-card">
          <span className="metric-label">Registered Sensors</span>
          <strong className="sensor-stat-value">{counts.total}</strong>
        </div>
        <div className="card sensor-stat-card stat-online">
          <span className="metric-label">Online</span>
          <strong className="sensor-stat-value">{counts.online}</strong>
        </div>
        <div className="card sensor-stat-card stat-offline">
          <span className="metric-label">Offline</span>
          <strong className="sensor-stat-value">{counts.offline}</strong>
        </div>
        <div className="card sensor-stat-card stat-unknown">
          <span className="metric-label">Unknown</span>
          <strong className="sensor-stat-value">{counts.unknown}</strong>
        </div>
      </section>

      <section
        className="sensor-forwarding-summary"
        aria-label="Event forwarding telemetry summary"
      >
        <div className="card sensor-stat-card">
          <span className="metric-label">Forwarding Telemetry Reported</span>
          <strong className="sensor-stat-value">{counts.reportingForwarding}</strong>
        </div>
        <div
          className={`card sensor-stat-card${
            counts.withForwardingFailures > 0 ? " stat-offline" : ""
          }`}
        >
          <span className="metric-label">With Consecutive Failures</span>
          <strong className="sensor-stat-value">{counts.withForwardingFailures}</strong>
        </div>
        <div className="card sensor-stat-card stat-unknown">
          <span className="metric-label">Forwarding Telemetry Unavailable</span>
          <strong className="sensor-stat-value">{counts.unavailableForwarding}</strong>
        </div>
      </section>

      {!sensors || sensors.length === 0 ? (
        <EmptyState
          title="No registered sensors found"
          description="The HoneyTrace sensor health API returned an empty sensor registry."
        />
      ) : (
        <section className="sensor-cards-grid" aria-label="Individual sensor health cards">
          {sensors.map((sensor) => {
            const statusMeta = getStatusMeta(sensor.status);
            return (
              <article
                key={sensor.sensor_id}
                className={`card sensor-card ${sensor.status}`}
              >
                <div className="sensor-card-header">
                  <div className="sensor-identity">
                    <div className={`sensor-proto-icon proto-${sensor.protocol}`}>
                      {getProtocolIcon(sensor.protocol)}
                    </div>
                    <div>
                      <h3>{sensor.sensor_name}</h3>
                      <div className="sensor-id-line">
                        <span className="mono muted-text">{sensor.sensor_id}</span>
                        <span className={`proto-badge proto-${sensor.protocol}`}>
                          {sensor.protocol.toUpperCase()}
                        </span>
                      </div>
                    </div>
                  </div>
                  <span className={`sensor-status-badge ${statusMeta.className}`}>
                    {statusMeta.icon}
                    {statusMeta.label}
                  </span>
                </div>

                <div className="sensor-endpoint-row">
                  <span className="meta-label">Endpoint:</span>
                  <span className="mono sensor-endpoint-val">
                    {sensor.host}:{sensor.port}
                  </span>
                </div>

                <div className="sensor-subsection">
                  <div className="sensor-subsection-title">
                    <span>Heartbeat Health (Process Liveness)</span>
                    <span className="muted-text mono">
                      timeout {sensor.heartbeat_timeout_seconds}s
                    </span>
                  </div>
                  <dl className="sensor-kv-list">
                    <div>
                      <dt>Last Heartbeat</dt>
                      <dd>
                        <div className="mono">
                          {formatLocalizedTimestamp(sensor.last_heartbeat_at)}
                        </div>
                        <span className="muted-text sensor-relative">
                          {sensor.last_heartbeat_at
                            ? formatRelativeTime(sensor.last_heartbeat_at, nowMs)
                            : "No heartbeat received yet"}
                        </span>
                      </dd>
                    </div>
                    <div>
                      <dt>Seconds Since Heartbeat</dt>
                      <dd className="mono">
                        {sensor.seconds_since_heartbeat !== null
                          ? `${sensor.seconds_since_heartbeat.toFixed(1)}s`
                          : "—"}
                      </dd>
                    </div>
                  </dl>
                </div>

                <div className="sensor-subsection">
                  <div className="sensor-subsection-title">
                    <span>Event Activity (Ingestion Telemetry)</span>
                  </div>
                  <dl className="sensor-kv-list">
                    <div>
                      <dt>Total Events Received</dt>
                      <dd className="sensor-event-count">
                        {sensor.total_events_received.toLocaleString()}
                      </dd>
                    </div>
                    <div>
                      <dt>Last Event Received</dt>
                      <dd>
                        <div className="mono">
                          {formatLocalizedTimestamp(sensor.last_event_at)}
                        </div>
                        <span className="muted-text sensor-relative">
                          {sensor.last_event_at
                            ? formatRelativeTime(sensor.last_event_at, nowMs)
                            : "No events recorded"}
                        </span>
                      </dd>
                    </div>
                  </dl>
                </div>

                <div className="sensor-subsection">
                  <div className="sensor-subsection-title">
                    <span>Event Forwarding Health</span>
                  </div>
                  <dl className="sensor-kv-list">
                    <div>
                      <dt>Consecutive Forwarding Failures</dt>
                      <dd>
                        {sensor.consecutive_forwarding_failures === null ? (
                          <span className="muted-text">Not yet reported</span>
                        ) : sensor.consecutive_forwarding_failures === 0 ? (
                          <span className="sensor-ok-text">No consecutive failures</span>
                        ) : (
                          <span className="sensor-failure-badge">
                            <AlertTriangle size={13} aria-hidden="true" />{" "}
                            {sensor.consecutive_forwarding_failures} consecutive{" "}
                            {sensor.consecutive_forwarding_failures === 1
                              ? "failure"
                              : "failures"}
                          </span>
                        )}
                      </dd>
                    </div>
                    <div>
                      <dt>Last Successful Forward</dt>
                      <dd>
                        {sensor.last_successful_forward_at === null ? (
                          <span className="muted-text">No successful forward recorded</span>
                        ) : (
                          <>
                            <div className="mono">
                              {formatLocalizedTimestamp(sensor.last_successful_forward_at)}
                            </div>
                            <span className="muted-text sensor-relative">
                              {formatRelativeTime(sensor.last_successful_forward_at, nowMs)}
                            </span>
                          </>
                        )}
                      </dd>
                    </div>
                    <div>
                      <dt>Pending Event Queue</dt>
                      <dd>
                        {sensor.pending_event_count === null ? (
                          <span className="muted-text">Unknown (not reported)</span>
                        ) : sensor.pending_event_count === 0 ? (
                          <span className="sensor-ok-text">Empty (0)</span>
                        ) : (
                          <span className="sensor-failure-badge">
                            <AlertTriangle size={13} aria-hidden="true" />{" "}
                            {sensor.pending_event_count} pending
                          </span>
                        )}
                      </dd>
                    </div>
                  </dl>
                  {sensor.consecutive_forwarding_failures === null && (
                    <p className="muted-text sensor-relative">
                      Forwarding telemetry has not been reported by this sensor yet.
                    </p>
                  )}
                </div>
              </article>
            );
          })}
        </section>
      )}
    </div>
  );
}
