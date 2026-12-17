'use client';

import Link from 'next/link';
import { Suspense, useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { ApiError, apiGet, apiSend, qs } from '@/lib/api';
import { RISK_BADGE, formatDateTime, ipPort } from '@/lib/format';
import type { ReportListItem, ReportPage } from '@/lib/types';
import { useApp } from '@/components/AppProvider';

function ReportList() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { meta, user, notify } = useApp();
  const canDelete = Boolean(user?.is_staff || user?.is_superuser);
  const start = searchParams.get('start') ?? '';
  const end = searchParams.get('end') ?? '';
  const page = Number(searchParams.get('page') ?? '1') || 1;

  const [filter, setFilter] = useState({ start, end });
  const [data, setData] = useState<ReportPage | null>(null);
  const [error, setError] = useState('');
  const [reload, setReload] = useState(0);
  const [deletingId, setDeletingId] = useState<number | null>(null);

  useEffect(() => {
    setFilter({ start, end });
    setError('');
    apiGet<ReportPage>(`/reports${qs({ start, end, page })}`)
      .then(setData)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Не удалось загрузить отчёты'));
  }, [start, end, page, reload]);

  const go = (params: Record<string, string | number>) => router.push(`/reports${qs(params)}`);

  async function remove(r: ReportListItem) {
    const where = r.incident_id ? ` Инцидент #${r.incident_id} останется.` : '';
    if (!window.confirm(`Удалить отчёт #${r.id}?${where} Отправленное во внешние сервисы там не удалится.`)) return;
    setDeletingId(r.id);
    try {
      await apiSend('DELETE', `/reports/${r.id}`);
      notify({ level: 'success', text: `Отчёт #${r.id} удалён` });
      // удалён последний отчёт на странице — на предыдущую
      if (data && data.items.length === 1 && page > 1) go({ start, end, page: page - 1 });
      else setReload((n) => n + 1);
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось удалить отчёт' });
    } finally {
      setDeletingId(null);
    }
  }
  const columns = canDelete ? 9 : 8;

  return (
    <>
      <h1>Список отчетов</h1>
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          go({ start: filter.start, end: filter.end });
        }}
      >
        <label>
          С:
          <input type="date" className="input" value={filter.start}
                 onChange={(e) => setFilter({ ...filter, start: e.target.value })} />
        </label>
        <label>
          По:
          <input type="date" className="input" value={filter.end}
                 onChange={(e) => setFilter({ ...filter, end: e.target.value })} />
        </label>
        <button type="submit" className="btn btn-primary">Отфильтровать</button>
        <button type="button" className="btn btn-outline" onClick={() => go({})}>Сбросить</button>
        {data && <span className="muted">Найдено: {data.total}</span>}
      </form>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th>Дата и время</th>
              <th>Тип угрозы</th>
              <th>Источник</th>
              <th>Назначение</th>
              <th>Организация</th>
              <th>Средство</th>
              <th>Критичность</th>
              <th>Инцидент</th>
              {canDelete && <th />}
            </tr>
          </thead>
          <tbody>
            {data?.items.map((r) => (
              <tr key={r.id}>
                <td className="nowrap">{formatDateTime(r.detection_date, meta.time_zone)}</td>
                <td>
                  <Link href={`/reports/${r.id}`}>{r.attack_type || `Отчёт #${r.id}`}</Link>
                </td>
                <td className="mono">{r.source_ip}</td>
                <td className="mono">{ipPort(r.destination_ip, r.destination_port)}</td>
                <td>{r.organization?.name_ru ?? '—'}</td>
                <td>{r.detection_tool}</td>
                <td>
                  <span className={RISK_BADGE[r.risk_assessment]}>{r.risk_assessment}</span>
                </td>
                <td>
                  {r.incident_id ? <Link href={`/incidents/${r.incident_id}`}>#{r.incident_id}</Link> : '—'}
                </td>
                {canDelete && (
                  <td className="nowrap">
                    <button type="button" className="btn btn-danger-link small" disabled={deletingId === r.id}
                            title={`Удалить отчёт #${r.id}`} onClick={() => remove(r)}>
                      {deletingId === r.id ? 'Удаление…' : 'Удалить'}
                    </button>
                  </td>
                )}
              </tr>
            ))}
            {data && !data.items.length && (
              <tr>
                <td colSpan={columns} className="center muted">Нет отчетов за выбранный период</td>
              </tr>
            )}
            {!data && !error && (
              <tr>
                <td colSpan={columns} className="center muted">Загрузка…</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {data && data.pages > 1 && (
        <div className="pagination">
          <button className="btn btn-outline" disabled={data.page <= 1}
                  onClick={() => go({ start, end, page: data.page - 1 })}>
            ← Назад
          </button>
          <span>
            Страница {data.page} из {data.pages}
          </span>
          <button className="btn btn-outline" disabled={data.page >= data.pages}
                  onClick={() => go({ start, end, page: data.page + 1 })}>
            Вперед →
          </button>
        </div>
      )}
    </>
  );
}

export default function ReportsPage() {
  return (
    <Suspense>
      <ReportList />
    </Suspense>
  );
}
