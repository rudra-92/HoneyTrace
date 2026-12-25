import { useMemo } from "react";
import { Info } from "lucide-react";
import type { EvidenceAlert, EvidenceTimelineEvent } from "../../types/evidence";
import { EmptyState } from "../StateFeedback";
import { TimelineEventCard } from "./TimelineEventCard";

function formatDelta(prevIso: string, currIso: string): string | null {
  const prevMs = Date.parse(prevIso);
  const currMs = Date.parse(currIso);
  if (!Number.isFinite(prevMs) || !Number.isFinite(currMs)) {
    return null;
  }
  const diffSec = Math.max(0, Math.round((currMs - prevMs) / 1000));
  if (diffSec < 60) {
    return `+${diffSec}s`;
  }
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  if (mins < 60) {
    return secs > 0 ? `+${mins}m ${secs}s` : `+${mins}m`;
  }
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `+${hrs}h ${remMins}m` : `+${hrs}h`;
}

export interface AttackTimelineProps {
  timeline: EvidenceTimelineEvent[];
  alerts: EvidenceAlert[];
  selectedEventId: string | null;
  onSelectEvent: (event: EvidenceTimelineEvent) => void;
}

export function AttackTimeline({
  timeline,
  alerts,
  selectedEventId,
  onSelectEvent,
}: AttackTimelineProps) {
  const alertsById = useMemo(() => {
    const map = new Map<string, EvidenceAlert>();
    for (const alert of alerts) {
      map.set(alert.alert_id, alert);
    }
    return map;
  }, [alerts]);

  const orderedTimeline = useMemo(() => {
    return [...timeline].sort((a, b) => {
      const timeCmp = Date.parse(a.timestamp_utc) - Date.parse(b.timestamp_utc);
      if (timeCmp !== 0 && Number.isFinite(timeCmp)) {
        return timeCmp;
      }
      return a.event_id.localeCompare(b.event_id);
    });
  }, [timeline]);

  if (orderedTimeline.length === 0) {
    return (
      <EmptyState
        title="No timeline events in evidence package"
        description="No alert-linked observed events were returned for this incident."
      />
    );
  }

  return (
    <section className="card timeline-section" aria-label="Attack Journey Timeline">
      <div className="timeline-header">
        <div>
          <div className="panel-title-row">
            <h2>Chronological Attack Journey ({orderedTimeline.length})</h2>
            <span className="origin-badge origin-observed">Observed</span>
          </div>
          <p className="timeline-scope-note">
            <Info size={14} className="inline-icon" aria-hidden="true" /> Evidence-backed timeline
            constructed exclusively from alert-linked events stored by HoneyTrace sensors. Unalerted
            background events are not included, and timestamps preserve actual sensor records.
          </p>
        </div>
        <div className="protocol-legend">
          <span className="proto-badge proto-http">HTTP</span>
          <span className="proto-badge proto-ssh">SSH</span>
          <span className="proto-badge proto-database">Database</span>
        </div>
      </div>

      <ol className="timeline-list">
        {orderedTimeline.map((event, idx) => {
          const prevEvent = idx > 0 ? orderedTimeline[idx - 1] : undefined;
          const timeDeltaLabel = prevEvent
            ? formatDelta(prevEvent.timestamp_utc, event.timestamp_utc)
            : null;
          const linkedAlerts = event.linked_alert_ids
            .map((id) => alertsById.get(id))
            .filter((item): item is EvidenceAlert => item !== undefined);

          return (
            <TimelineEventCard
              key={event.event_id}
              event={event}
              linkedAlerts={linkedAlerts}
              selected={event.event_id === selectedEventId}
              timeDeltaLabel={timeDeltaLabel}
              onSelect={onSelectEvent}
            />
          );
        })}
      </ol>
    </section>
  );
}
