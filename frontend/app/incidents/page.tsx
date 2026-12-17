'use client';

import Link from 'next/link';
import { Suspense, useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { ApiError, apiGet, apiSend, qs } from '@/lib/api';
import { RISK_BADGE, STATUS_BADGE, formatDateTime, ipPort } from '@/lib/format';
import type { IncidentListItem, IncidentPage, Organization } from '@/lib/types';
import { useApp } from '@/components/AppProvider';
import { TagList, normalizeTag } from '@/components/TagInput';

const FILTER_KEYS = ['status', 'organization_id', 'tag', 'source_ip'] as const;
type Filter = Record<(typeof FILTER_KEYS)[number], string>;

function IncidentList() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { meta, user, notify } = useApp();
  const canDelete = Boolean(user?.is_staff || user?.is_superuser);

  const current = Object.fromEntries(FILTER_KEYS.map((k) => [k, searchParams.get(k) ?? ''])) as Filter;
  const page = Number(searchParams.get('page') ?? '1') || 1;
  const queryKey = searchParams.toString();

  const [filter, setFilter] = useState<Filter>(current);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [data, setData] = useState<IncidentPage | null>(null);
  const [error, setError] = useState('');
  const [reload, setReload] = useState(0);
  const [deletingId, setDeletingId] = useState<number | null>(null);

  useEffect(() => {
    apiGet<Organization[]>('/organizations').then(setOrganizations).catch(() => undefined);
  }, []);

  useEffect(() => {
    setFilter(current);
    setError('');
    apiGet<IncidentPage>(`/incidents${qs({ ...current, page })}`)
      .then(setData)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Не удалось загрузить инциденты'));
  }, [queryKey, reload]); // current и page выводятся из queryKey

  const go = (params: Record<string, string | number>) => router.push(`/incidents${qs(params)}`);
  const statusLabel = (value: string) => meta.incident_statuses.find((s) => s.value === value)?.label ?? value;
  const set = (key: keyof Filter, value: string) => setFilter((f) => ({ ...f, [key]: value }));

  async function remove(i: IncidentListItem) {
    if (!window.confirm(`Удалить инцидент #${i.id} «${i.title}» с атрибутами? Событие в MISP, если отправлялось, останется.`)) return;
    const withReports = i.reports_count > 0 && window.confirm(
      `Удалить также отчёты инцидента #${i.id} (${i.reports_count})?

`
      + 'OK — удалить отчёты, Отмена — оставить их без инцидента.');
    setDeletingId(i.id);
    try {
      await apiSend('DELETE', `/incidents/${i.id}${withReports ? '?with_reports=true' : ''}`);
      notify({ level: 'success', text: `Инцидент #${i.id} удалён` });
      // удалён последний инцидент на странице — на предыдущую
      if (data && data.items.length === 1 && page > 1) go({ ...current, page: page - 1 });
      else setReload((n) => n + 1);
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось удалить инцидент' });
    } finally {
      setDeletingId(null);
    }
  }
  const columns = canDelete ? 11 : 10;

  return (
    <>
      <div className="row-between">
        <h1>Инциденты</h1>
        <Link href="/incidents/new" className="btn btn-primary">+ Новый инцидент</Link>
      </div>
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          go({ ...filter, tag: normalizeTag(filter.tag), source_ip: filter.source_ip.trim() });
        }}
      >
        <label>
          Статус:
          <select className="input" value={filter.status} onChange={(e) => set('status', e.target.value)}>
            <option value="">Все</option>
            {meta.incident_statuses.map((s) => (
              <option key={s.value} value={s.value}>{s.label}</option>
            ))}
          </select>
        </label>
        <label>
          Организация:
          <select className="input" value={filter.organization_id}
                  onChange={(e) => set('organization_id', e.target.value)}>
            <option value="">Все</option>
            {organizations.map((o) => (
              <option key={o.id} value={o.id}>{o.name_ru}</option>
            ))}
          </select>
        </label>
        <label>
          Тег:
          <input className="input" placeholder="tlp:amber" value={filter.tag}
                 onChange={(e) => set('tag', e.target.value)} />
        </label>
        <label>
          IP источника:
          <input className="input" placeholder="10.0.0.1" value={filter.source_ip}
                 onChange={(e) => set('source_ip', e.target.value)} />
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
              <th>#</th>
              <th>Инцидент</th>
              <th>Статус</th>
              <th>Критичность</th>
              <th>Источник</th>
              <th>Назначение</th>
              <th>Организация</th>
              <th className="num">Отчётов</th>
              <th>Последний раз</th>
              <th>Теги</th>
              {canDelete && <th />}
            </tr>
          </thead>
          <tbody>
            {data?.items.map((i) => (
              <tr key={i.id}>
                <td className="num">{i.id}</td>
                <td>
                  <Link href={`/incidents/${i.id}`}>{i.title}</Link>
                </td>
                <td><span className={STATUS_BADGE[i.status]}>{statusLabel(i.status)}</span></td>
                <td><span className={RISK_BADGE[i.severity]}>{i.severity}</span></td>
                <td className="mono">{i.source_ip}</td>
                <td className="mono">{ipPort(i.destination_ip, i.destination_port)}</td>
                <td>{i.organization?.name_ru ?? '—'}</td>
                <td className="num">{i.reports_count}</td>
                <td className="nowrap">{formatDateTime(i.last_seen, meta.time_zone)}</td>
                <td><TagList tags={i.tags} /></td>
                {canDelete && (
                  <td className="nowrap">
                    <button type="button" className="btn btn-danger-link small" disabled={deletingId === i.id}
                            title={`Удалить инцидент #${i.id}`} onClick={() => remove(i)}>
                      {deletingId === i.id ? 'Удаление…' : 'Удалить'}
                    </button>
                  </td>
                )}
              </tr>
            ))}
            {data && !data.items.length && (
              <tr>
                <td colSpan={columns} className="center muted">Инцидентов не найдено</td>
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
                  onClick={() => go({ ...current, page: data.page - 1 })}>
            ← Назад
          </button>
          <span>
            Страница {data.page} из {data.pages}
          </span>
          <button className="btn btn-outline" disabled={data.page >= data.pages}
                  onClick={() => go({ ...current, page: data.page + 1 })}>
            Вперед →
          </button>
        </div>
      )}
    </>
  );
}

export default function IncidentsPage() {
  return (
    <Suspense>
      <IncidentList />
    </Suspense>
  );
}
