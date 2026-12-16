'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { ApiError, apiGet, qs } from '@/lib/api';
import { RISK_BADGE, STATUS_BADGE, formatDateTime, ipPort } from '@/lib/format';
import type { SimilarIncident } from '@/lib/types';
import { useApp } from './AppProvider';
import { TagList } from './TagInput';

const IP_PATTERN = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:.]*$/;
const HINT = 'Введите IP источника, чтобы найти инциденты, где он уже встречался.';

type State =
  | { kind: 'idle'; message: string }
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'done'; items: SimilarIncident[] };

/**
 * Инциденты (любых организаций), где этот IP уже встречался — источником или назначением.
 * Проверка перед созданием инцидента: возможно, лучше добавить отчёт к существующему.
 */
export default function SimilarIncidentsPanel({ ip, excludeId }: { ip: string; excludeId?: number }) {
  const { meta } = useApp();
  const [state, setState] = useState<State>({ kind: 'idle', message: HINT });
  const statusLabel = (value: string) => meta.incident_statuses.find((s) => s.value === value)?.label ?? value;

  useEffect(() => {
    const value = ip.trim();
    if (!value) {
      setState({ kind: 'idle', message: HINT });
      return;
    }
    if (!IP_PATTERN.test(value)) {
      setState({ kind: 'idle', message: 'Некорректный IP-адрес.' });
      return;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => {
      setState({ kind: 'loading' });
      apiGet<SimilarIncident[]>(`/incidents/similar${qs({ source_ip: value, exclude: excludeId })}`, controller.signal)
        .then((items) => setState({ kind: 'done', items }))
        .catch((err) => {
          if (controller.signal.aborted) return;
          setState({
            kind: 'error',
            message: err instanceof ApiError && err.status === 400 ? 'Некорректный IP-адрес.' : 'Не удалось выполнить поиск.',
          });
        });
    }, 400);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [ip, excludeId]);

  let badge = <span className="badge badge-muted">—</span>;
  if (state.kind === 'loading') badge = <span className="badge badge-muted">…</span>;
  if (state.kind === 'error') badge = <span className="badge badge-critical">!</span>;
  if (state.kind === 'done')
    badge = <span className={state.items.length ? 'badge badge-medium' : 'badge badge-ok'}>{state.items.length}</span>;

  return (
    <div className="card sticky">
      <div className="card-header row-between">
        <span>Инциденты с этим IP</span>
        {badge}
      </div>
      <div className="card-body scroll-y">
        {(state.kind === 'idle' || state.kind === 'error') && <p className="muted">{state.message}</p>}
        {state.kind === 'loading' && <p className="muted">Поиск…</p>}
        {state.kind === 'done' && !state.items.length && <p className="muted">Инцидентов с этим IP нет.</p>}
        {state.kind === 'done' &&
          state.items.map(({ incident, roles }) => (
            <div key={incident.id} className="correlation-item">
              <div className="row-between">
                <Link href={`/incidents/${incident.id}`} target="_blank" className="strong">
                  #{incident.id} — {incident.title}
                </Link>
                <span className="actions">
                  <span className={STATUS_BADGE[incident.status]}>{statusLabel(incident.status)}</span>
                  <span className={RISK_BADGE[incident.severity]}>{incident.severity}</span>
                </span>
              </div>
              <div className="small muted">
                {incident.organization?.name_ru ?? 'без организации'} · {roles.join(', ')} ·{' '}
                <span className="mono">{incident.source_ip} → {ipPort(incident.destination_ip, incident.destination_port)}</span>
              </div>
              <div className="small muted">
                последний раз {formatDateTime(incident.last_seen, meta.time_zone)} · отчётов: {incident.reports_count}
              </div>
              {incident.tags.length > 0 && <TagList tags={incident.tags} />}
            </div>
          ))}
      </div>
    </div>
  );
}
