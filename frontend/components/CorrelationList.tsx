'use client';

import Link from 'next/link';
import { RISK_BADGE, STATUS_BADGE, formatDateTime } from '@/lib/format';
import type { CorrelatedIncident } from '@/lib/types';
import { useApp } from './AppProvider';

/** Инциденты (любых организаций) с теми же значениями атрибутов (у которых корреляция включена). */
export default function CorrelationList({ items }: { items: CorrelatedIncident[] }) {
  const { meta } = useApp();
  const statusLabel = (value: string) => meta.incident_statuses.find((s) => s.value === value)?.label ?? value;

  if (!items.length) return <p className="muted">Совпадений с другими инцидентами нет.</p>;

  return (
    <div className="correlations">
      {items.map(({ incident, matches }) => (
        <div key={incident.id} className="correlation-item">
          <div className="row-between">
            <Link href={`/incidents/${incident.id}`} className="strong">
              #{incident.id} — {incident.title}
            </Link>
            <span className="actions">
              <span className={STATUS_BADGE[incident.status]}>{statusLabel(incident.status)}</span>
              <span className={RISK_BADGE[incident.severity]}>{incident.severity}</span>
            </span>
          </div>
          <div className="small muted">
            {incident.organization?.name_ru ?? 'без организации'} · последний раз{' '}
            {formatDateTime(incident.last_seen, meta.time_zone)} · отчётов: {incident.reports_count}
          </div>
          <div className="match-list">
            {matches.map((m) => (
              <span key={`${m.type}:${m.other_type}:${m.value}`} className="match"
                    title={m.type === m.other_type ? undefined : `У другого инцидента: ${m.other_label}`}>
                <span className="muted">
                  {m.label}{m.type === m.other_type ? '' : ` ↔ ${m.other_label}`}:
                </span>{' '}
                <span className="mono">{m.value}</span>
              </span>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
