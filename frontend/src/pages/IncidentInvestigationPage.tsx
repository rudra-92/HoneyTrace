import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { AlertTriangle, ArrowLeft, Shield } from "lucide-react";
import { ApiClientError } from "../api/client";
import { getIncidentEvidence } from "../api/evidence";
import { listIncidents } from "../api/incidents";
import { AIInvestigationPanel } from "../components/attack-journey/AIInvestigationPanel";
import { AttackTimeline } from "../components/attack-journey/AttackTimeline";
import { EventDetailPanel } from "../components/attack-journey/EventDetailPanel";
import { MitreSummaryPanel } from "../components/attack-journey/MitreSummaryPanel";
import { ThreatMemoryPanel } from "../components/attack-journey/ThreatMemoryPanel";
import { EmptyState, ErrorState, LoadingState } from "../components/StateFeedback";
import { useAsyncResource } from "../hooks/useAsyncResource";
import type { EvidenceAlert, EvidenceTimelineEvent, IncidentEvidencePackage } from "../types/evidence";

function IncidentPickerView() {
  const { data, loading, error, refetch } = useAsyncResource(
    (signal) => listIncidents({ limit: 20 }, signal),
    []
  );

  if (loading) {
    return <LoadingState message="Loading correlated incidents for Attack Journey..." />;
  }
  if (error) {
    return <ErrorState message={error} onRetry={refetch} />;
  }
  if (!data || data.length === 0) {
    return (
      <EmptyState
        title="No incidents available"
        description="Once correlated activity across multiple honeypots generates an incident, select it here to inspect its Attack Journey."
        action={
          <Link className="btn-secondary" to="/incidents">
            View Incidents
          </Link>
        }
      />
    );
  }

  const latest = data[0];

  return (
    <div className="page-stack">
      {latest && (
        <section className="card">
          <div className="card-header">
            <div>
              <h2>Latest Incident Timeline</h2>
              <p className="mono muted-text">{latest.incident_id}</p>
            </div>
            <div className="timeline-badges">
              <span className={`badge severity-${latest.severity}`}>{latest.severity}</span>
              <span className="badge status-pill">{latest.status}</span>
            </div>
          </div>
          <p>{latest.title}</p>
          <div className="investigation-metrics">
            <div className="metric-box">
              <span className="metric-label">Source IP</span>
              <strong className="mono">{latest.source_ip}</strong>
            </div>
            <div className="metric-box">
              <span className="metric-label">Honeypots</span>
              <strong className="mono">{latest.honeypot_ids.join(", ")}</strong>
            </div>
            <div className="metric-box">
              <span className="metric-label">Alerts</span>
              <strong className="mono">{latest.alert_count}</strong>
            </div>
            <div className="metric-box">
              <span className="metric-label">Last Seen</span>
              <strong className="mono">{new Date(latest.last_seen).toLocaleString()}</strong>
            </div>
          </div>
          <div className="aj-entry-actions">
            <Link className="btn-primary" to={`/attack-journey/${latest.incident_id}`}>
              Open Attack Journey →
            </Link>
            <Link className="btn-secondary" to="/incidents">
              Browse All Incidents
            </Link>
          </div>
        </section>
      )}

      {data.length > 1 && (
        <section className="card">
          <h3>Quick Jump to Recent Timelines</h3>
          <div className="aj-quick-grid">
            {data.slice(1, 7).map((inc) => (
              <Link
                key={inc.incident_id}
                to={`/attack-journey/${inc.incident_id}`}
                className="aj-quick-card"
              >
                <div className="demo-title-line">
                  <span className={`badge severity-${inc.severity}`}>{inc.severity}</span>
                  <span className="mono muted-text">{inc.source_ip}</span>
                </div>
                <strong className="aj-quick-title">{inc.title}</strong>
                <span className="mono muted-text">{inc.honeypot_ids.join(" → ")}</span>
              </Link>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

export function IncidentInvestigationPage() {
  const { incidentId } = useParams<{ incidentId?: string }>();
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [notFoundError, setNotFoundError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<"journey" | "threat-memory" | "ai">("journey");

  const {
    data: evidence,
    loading,
    error,
    refetch,
  } = useAsyncResource<IncidentEvidencePackage | null>(
    async (signal) => {
      setNotFoundError(null);
      if (!incidentId) {
        return null;
      }
      try {
        return await getIncidentEvidence(incidentId, { max_alerts: 25, max_events: 100 }, signal);
      } catch (err) {
        if (err instanceof ApiClientError && err.status === 404) {
          setNotFoundError(err.detail);
          return null;
        }
        throw err;
      }
    },
    [incidentId]
  );

  useEffect(() => {
    if (!evidence || evidence.timeline.length === 0) {
      setSelectedEventId(null);
      return;
    }
    setSelectedEventId((current) => {
      if (current && evidence.timeline.some((ev) => ev.event_id === current)) {
        return current;
      }
      return evidence.timeline[0]?.event_id ?? null;
    });
  }, [evidence]);

  const alertsById = useMemo(() => {
    const map = new Map<string, EvidenceAlert>();
    if (!evidence) {
      return map;
    }
    for (const alert of evidence.alerts) {
      map.set(alert.alert_id, alert);
    }
    return map;
  }, [evidence]);

  const availableEventIds = useMemo(() => {
    if (!evidence) {
      return new Set<string>();
    }
    return new Set(evidence.timeline.map((ev) => ev.event_id));
  }, [evidence]);

  const selectedEvent: EvidenceTimelineEvent | null = useMemo(() => {
    if (!evidence || !selectedEventId) {
      return null;
    }
    return evidence.timeline.find((ev) => ev.event_id === selectedEventId) ?? null;
  }, [evidence, selectedEventId]);

  if (!incidentId) {
    return <IncidentPickerView />;
  }

  if (loading) {
    return <LoadingState message="Collecting chronological incident evidence..." />;
  }

  if (notFoundError) {
    return (
      <EmptyState
        title="Incident not found (404)"
        description={notFoundError}
        action={
          <Link className="btn-secondary" to="/incidents">
            <ArrowLeft size={14} />
            Back to Incidents
          </Link>
        }
      />
    );
  }

  if (error) {
    return <ErrorState message={error} onRetry={refetch} />;
  }

  if (!evidence) {
    return (
      <EmptyState
        title="No evidence available"
        description="No evidence package was returned for this incident."
        action={
          <Link className="btn-secondary" to="/incidents">
            <ArrowLeft size={14} />
            Back to Incidents
          </Link>
        }
      />
    );
  }

  const { incident, alerts, timeline, mitre_summary, metadata } = evidence;

  return (
    <div className="page-stack">
      <div className="breadcrumb-bar">
        <Link className="card-link" to="/incidents">
          <ArrowLeft size={14} className="inline-icon" /> Back to Incidents
        </Link>
      </div>

      <section className="card">
        <div className="card-header">
          <div>
            <h2>{incident.title}</h2>
            <p className="mono muted-text">Incident ID: {incident.incident_id}</p>
          </div>
          <div className="timeline-badges">
            <span className={`badge severity-${incident.severity}`}>{incident.severity}</span>
            <span className="badge status-pill">{incident.status}</span>
          </div>
        </div>

        <p>{incident.description}</p>

        <div className="investigation-metrics">
          <div className="metric-box">
            <span className="metric-label">Observed Source IP</span>
            <strong className="mono">{incident.source_ip}</strong>
          </div>
          <div className="metric-box">
            <span className="metric-label">Simulation ID</span>
            <strong className="mono">{incident.simulation_id ?? "None (live/default)"}</strong>
          </div>
          <div className="metric-box">
            <span className="metric-label">First Seen</span>
            <strong className="mono">{new Date(incident.first_seen).toLocaleString()}</strong>
          </div>
          <div className="metric-box">
            <span className="metric-label">Last Seen</span>
            <strong className="mono">{new Date(incident.last_seen).toLocaleString()}</strong>
          </div>
          <div className="metric-box">
            <span className="metric-label">Included Alerts</span>
            <strong>
              {metadata.included_alerts} / {metadata.total_alerts}
            </strong>
          </div>
          <div className="metric-box">
            <span className="metric-label">Included Events</span>
            <strong>
              {metadata.included_events} / {metadata.total_events}
            </strong>
          </div>
          <div className="metric-box">
            <span className="metric-label">Honeypots</span>
            <strong>{incident.honeypot_ids.join(", ")}</strong>
          </div>
        </div>
      </section>

      {metadata.truncated && (
        <div className="notice-banner warning-banner" role="alert">
          <AlertTriangle size={18} aria-hidden="true" />
          <div>
            <strong>Evidence Truncated</strong>
            <p>
              Showing {metadata.included_alerts} of {metadata.total_alerts} alerts and{" "}
              {metadata.included_events} of {metadata.total_events} distinct events (collection
              bounds: max_alerts={metadata.max_alerts}, max_events={metadata.max_events}). Most
              recent evidence is retained in chronological order.
            </p>
          </div>
        </div>
      )}

      <div className="notice-banner info-banner">
        <Shield size={18} aria-hidden="true" />
        <div>
          <strong>Evidence Integrity Notice</strong>
          <p>
            {metadata.untrusted_data_notice} Behavioral observations here do not by themselves
            establish real-world attacker identity.
          </p>
        </div>
      </div>

      <div className="investigation-tabs" role="tablist" aria-label="Investigation sections">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "journey"}
          className={`investigation-tab${activeTab === "journey" ? " active" : ""}`}
          onClick={() => setActiveTab("journey")}
        >
          Attack Journey &amp; MITRE ({timeline.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "threat-memory"}
          className={`investigation-tab${activeTab === "threat-memory" ? " active" : ""}`}
          onClick={() => setActiveTab("threat-memory")}
        >
          Threat Memory
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "ai"}
          className={`investigation-tab${activeTab === "ai" ? " active" : ""}`}
          onClick={() => setActiveTab("ai")}
        >
          AI Investigation
        </button>
      </div>

      {activeTab === "journey" ? (
        <>
          <div className="journey-grid">
            <AttackTimeline
              timeline={timeline}
              alerts={alerts}
              selectedEventId={selectedEventId}
              onSelectEvent={(ev) => setSelectedEventId(ev.event_id)}
            />
            <EventDetailPanel
              event={selectedEvent}
              alertsById={alertsById}
              onSelectEventId={setSelectedEventId}
            />
          </div>

          <MitreSummaryPanel
            mitreSummary={mitre_summary}
            alerts={alerts}
            alertsTruncated={metadata.alerts_truncated}
          />
        </>
      ) : activeTab === "threat-memory" ? (
        <ThreatMemoryPanel
          sourceIp={incident.source_ip}
          simulationId={incident.simulation_id}
          isIncidentScoped
        />
      ) : (
        <AIInvestigationPanel
          incidentId={incident.incident_id}
          alertsById={alertsById}
          availableEventIds={availableEventIds}
          onSelectEventInJourney={(eventId) => {
            setSelectedEventId(eventId);
            setActiveTab("journey");
          }}
        />
      )}
    </div>
  );
}
