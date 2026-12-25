import { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Info,
  Radar,
  ShieldAlert,
} from "lucide-react";
import type { EvidenceAlert, EvidenceMitreSummaryEntry } from "../../types/evidence";

interface MitreSummaryPanelProps {
  mitreSummary: EvidenceMitreSummaryEntry[];
  alerts: EvidenceAlert[];
  alertsTruncated?: boolean;
}

interface TacticGroup {
  tacticKey: string;
  tactic: string;
  tacticId: string;
  entries: EvidenceMitreSummaryEntry[];
}

export function MitreSummaryPanel({
  mitreSummary,
  alerts,
  alertsTruncated = false,
}: MitreSummaryPanelProps) {
  const [expandedTechniques, setExpandedTechniques] = useState<Record<string, boolean>>({});

  const alertsById = useMemo(() => {
    const map = new Map<string, EvidenceAlert>();
    for (const alert of alerts) {
      map.set(alert.alert_id, alert);
    }
    return map;
  }, [alerts]);

  const unmappedCounts = useMemo(() => {
    let tripwire = 0;
    let insufficientEvidence = 0;
    for (const alert of alerts) {
      if (alert.mitre_classification === "deception_tripwire") {
        tripwire += 1;
      } else if (alert.mitre_classification === "unmapped_insufficient_evidence") {
        insufficientEvidence += 1;
      }
    }
    return { tripwire, insufficientEvidence };
  }, [alerts]);

  const tacticGroups = useMemo<TacticGroup[]>(() => {
    const grouped = new Map<string, TacticGroup>();
    for (const entry of mitreSummary) {
      const key = `${entry.tactic_id}::${entry.tactic}`;
      let group = grouped.get(key);
      if (!group) {
        group = {
          tacticKey: key,
          tactic: entry.tactic,
          tacticId: entry.tactic_id,
          entries: [],
        };
        grouped.set(key, group);
      }
      group.entries.push(entry);
    }
    return Array.from(grouped.values()).sort((a, b) =>
      a.tacticId.localeCompare(b.tacticId)
    );
  }, [mitreSummary]);

  const toggleTechnique = (techniqueId: string) => {
    setExpandedTechniques((prev) => ({
      ...prev,
      [techniqueId]: !prev[techniqueId],
    }));
  };

  return (
    <section className="card mitre-summary-panel" aria-label="MITRE ATT&CK assessment">
      <div className="panel-header">
        <div>
          <div className="panel-title-row">
            <h2>
              <Radar size={18} className="inline-icon" aria-hidden="true" /> MITRE ATT&amp;CK
              Summary
            </h2>
            <span className="origin-badge origin-suspected">
              Suspected (Analytical Inference)
            </span>
          </div>
          <p className="muted-text">
            Technique associations are inferred deterministically from detection rules in the
            included alerts. They indicate suspected behavior—not confirmed attacker activity or
            attribution.
          </p>
        </div>
        <div className="mitre-summary-stats">
          <span className="stat-chip">
            {mitreSummary.length} {mitreSummary.length === 1 ? "technique" : "techniques"}
          </span>
          <span className="stat-chip">
            {tacticGroups.length} {tacticGroups.length === 1 ? "tactic" : "tactics"}
          </span>
        </div>
      </div>

      {alertsTruncated && (
        <div className="mitre-scope-note">
          <Info size={14} className="inline-icon" aria-hidden="true" />
          <span>
            Summary reflects only the {alerts.length} alerts retained within evidence limits;
            omitted alerts are not aggregated.
          </span>
        </div>
      )}

      {mitreSummary.length === 0 ? (
        <div className="mitre-empty-state">
          <ShieldAlert size={20} className="muted-icon" aria-hidden="true" />
          <div>
            <strong>No MITRE ATT&amp;CK techniques mapped</strong>
            <p className="muted-text">
              None of the {alerts.length} included {alerts.length === 1 ? "alert" : "alerts"}{" "}
              carry an automated MITRE ATT&amp;CK mapping. Rules without sufficient behavioral
              specificity or defensive deception tripwires remain unmapped rather than guessed.
            </p>
            {(unmappedCounts.tripwire > 0 || unmappedCounts.insufficientEvidence > 0) && (
              <div className="mitre-empty-badges">
                {unmappedCounts.tripwire > 0 && (
                  <span className="origin-badge origin-tripwire">
                    {unmappedCounts.tripwire} Deception Tripwire{" "}
                    {unmappedCounts.tripwire === 1 ? "alert" : "alerts"}
                  </span>
                )}
                {unmappedCounts.insufficientEvidence > 0 && (
                  <span className="origin-badge origin-unmapped">
                    {unmappedCounts.insufficientEvidence} Unmapped (Insufficient Evidence)
                  </span>
                )}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="mitre-tactic-groups">
          {tacticGroups.map((group) => (
            <div key={group.tacticKey} className="mitre-tactic-group">
              <div className="mitre-tactic-header">
                <span className="mitre-tactic-name">{group.tactic}</span>
                <span className="mono mitre-tactic-id">{group.tacticId}</span>
              </div>

              <div className="mitre-cards-grid">
                {group.entries.map((entry) => {
                  const isExpanded = Boolean(expandedTechniques[entry.technique_id]);
                  return (
                    <article key={entry.technique_id} className="mitre-card">
                      <div className="mitre-card-top">
                        <div>
                          <div className="mitre-id-row">
                            <span className="mono mitre-technique-id">{entry.technique_id}</span>
                            <span className="origin-badge origin-suspected">
                              {entry.mapping_status}
                            </span>
                          </div>
                          <h3 className="mitre-technique-name">{entry.technique_name}</h3>
                        </div>
                        {entry.reference_url && (
                          <a
                            href={entry.reference_url}
                            target="_blank"
                            rel="noreferrer"
                            className="mitre-ref-link"
                            title={`Open ${entry.technique_id} on MITRE ATT&CK`}
                          >
                            ATT&amp;CK <ExternalLink size={12} aria-hidden="true" />
                          </a>
                        )}
                      </div>

                      <div className="mitre-meta-row">
                        <span className="meta-label">Rules:</span>
                        <div className="chip-list">
                          {entry.supporting_rule_ids.map((ruleId) => (
                            <span key={ruleId} className="rule-chip mono">
                              {ruleId}
                            </span>
                          ))}
                        </div>
                      </div>

                      <div className="mitre-card-footer">
                        <button
                          type="button"
                          className="mitre-expand-btn"
                          onClick={() => toggleTechnique(entry.technique_id)}
                          aria-expanded={isExpanded}
                        >
                          {isExpanded ? (
                            <ChevronDown size={14} aria-hidden="true" />
                          ) : (
                            <ChevronRight size={14} aria-hidden="true" />
                          )}
                          <span>
                            Supporting Alerts ({entry.supporting_alert_ids.length})
                          </span>
                        </button>
                      </div>

                      {isExpanded && (
                        <ul className="mitre-supporting-alerts">
                          {entry.supporting_alert_ids.map((alertId) => {
                            const alert = alertsById.get(alertId);
                            return (
                              <li key={alertId} className="mitre-supporting-alert-item">
                                {alert ? (
                                  <>
                                    <div className="mitre-alert-line">
                                      <span className="mono">{alert.rule_id}</span>
                                      <span className={`badge severity-${alert.severity}`}>
                                        {alert.severity}
                                      </span>
                                    </div>
                                    <div className="mitre-alert-title">{alert.title}</div>
                                    <div className="mono muted-text">Alert ID: {alertId}</div>
                                  </>
                                ) : (
                                  <span className="mono muted-text">Alert ID: {alertId}</span>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </article>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
