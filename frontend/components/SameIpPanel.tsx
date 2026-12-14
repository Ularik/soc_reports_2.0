'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { ApiError, apiGet, qs } from '@/lib/api';
import type { SameIpReport } from '@/lib/types';

const IP_PATTERN = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:.]*$/;
const HINT = 'Введите «Источник угрозы», чтобы проверить, не отправлялся ли уже отчёт.';

type State =
  | { kind: 'idle'; message: string }
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'done'; reports: SameIpReport[] };

/** Отчёты, созданные сегодня с тем же source IP — защита от дублей. */
export default function SameIpPanel({ ip, refreshKey }: { ip: string; refreshKey: number }) {
  const [state, setState] = useState<State>({ kind: 'idle', message: HINT });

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
      apiGet<{ reports: SameIpReport[] }>(`/reports/same-ip-today${qs({ ip: value })}`, controller.signal)
        .then((data) => setState({ kind: 'done', reports: data.reports }))
        .catch((err) => {
          if (controller.signal.aborted) return;
          setState({
            kind: 'error',
            message: err instanceof ApiError && err.status === 400 ? 'Некорректный IP-адрес.' : 'Не удалось загрузить отчёты.',
          });
        });
    }, 400);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [ip, refreshKey]);

  let badge = <span className="badge badge-muted">—</span>;
  if (state.kind === 'loading') badge = <span className="badge badge-muted">…</span>;
  if (state.kind === 'error') badge = <span className="badge badge-critical">!</span>;
  if (state.kind === 'done')
    badge = (
      <span className={state.reports.length ? 'badge badge-medium' : 'badge badge-ok'}>{state.reports.length}</span>
    );

  return (
    <div className="card sticky">
      <div className="card-header row-between">
        <span>Отчёты за сегодня по IP</span>
        {badge}
      </div>
      <div className="card-body scroll-y">
        {state.kind === 'idle' && <p className="muted">{state.message}</p>}
        {state.kind === 'error' && <p className="muted">{state.message}</p>}
        {state.kind === 'loading' && <p className="muted">Загрузка…</p>}
        {state.kind === 'done' && !state.reports.length && <p className="muted">Сегодня отчётов с этим IP не было.</p>}
        {state.kind === 'done' &&
          state.reports.map((r) => (
            <div key={r.id} className="same-ip-item">
              <Link href={`/reports/${r.id}`} target="_blank" className="strong">
                #{r.id} — {r.attack_type || 'без типа'}
              </Link>
              <Row label="Создан" value={r.created_time + (r.user ? ` (${r.user})` : '')} />
              <Row label="Выявлено" value={r.detection_date} />
              <Row label="Организация" value={r.organization} />
              <Row label="Назначение" value={r.destination_ip} />
              <Row label="Средство" value={r.detection_tool} />
              <Row label="Критичность" value={r.risk_assessment} />
            </div>
          ))}
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="small">
      <span className="muted">{label}: </span>
      {value || '—'}
    </div>
  );
}
