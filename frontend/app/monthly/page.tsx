'use client';

import { useEffect, useState } from 'react';
import { ApiError, apiGet, apiSend, downloadFile, qs } from '@/lib/api';
import { RISK_BADGE, monthStartIso, todayIso } from '@/lib/format';
import type { MonthlyRow, Organization } from '@/lib/types';
import { useApp } from '@/components/AppProvider';

interface Filter {
  org_id: string;
  start: string;
  end: string;
}

export default function MonthlyPage() {
  const { meta, notify } = useApp();
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [filter, setFilter] = useState<Filter>({
    org_id: '',
    start: monthStartIso(meta.time_zone),
    end: todayIso(meta.time_zone),
  });
  const [applied, setApplied] = useState<Filter | null>(null);
  const [rows, setRows] = useState<MonthlyRow[] | null>(null);
  const [changes, setChanges] = useState<Record<number, string>>({});
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    apiGet<Organization[]>('/organizations').then(setOrganizations).catch(() => undefined);
  }, []);

  async function load(f: Filter) {
    if (!f.org_id || !f.start || !f.end) {
      notify({ level: 'warning', text: 'Выберите организацию и период' });
      return;
    }
    try {
      setRows(await apiGet<MonthlyRow[]>(`/monthly${qs({ ...f })}`));
      setApplied(f);
      setChanges({});
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось загрузить данные' });
    }
  }

  async function save() {
    const updates = Object.entries(changes)
      .filter(([, value]) => value)
      .map(([id, risk]) => ({ report_id: Number(id), risk_assessment: risk }));
    if (!updates.length || !applied) return;
    setSaving(true);
    try {
      const result = await apiSend<{ updated: number }>('POST', '/monthly/priorities', { updates });
      notify({ level: 'success', text: `Критичность изменена: ${result.updated}` });
      await load(applied);
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось сохранить' });
    } finally {
      setSaving(false);
    }
  }

  const changedCount = Object.values(changes).filter(Boolean).length;

  return (
    <>
      <div className="row-between">
        <h1>Ежемесячные отчеты</h1>
        <button className="btn btn-outline" disabled={!applied}
                onClick={() => applied && downloadFile(`/monthly/export${qs({ ...applied })}`)}>
          Экспорт в Word
        </button>
      </div>

      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          load(filter);
        }}
      >
        <label>
          Организация:
          <select className="input" value={filter.org_id}
                  onChange={(e) => setFilter({ ...filter, org_id: e.target.value })}>
            <option value="">— выбрать —</option>
            {organizations.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name_en}
              </option>
            ))}
          </select>
        </label>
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
        <button type="submit" className="btn btn-primary">Показать</button>
      </form>

      {rows === null && <p className="muted">Выберите организацию и период.</p>}
      {rows !== null && !rows.length && <p className="muted">Нет данных для выбранных параметров.</p>}
      {rows !== null && rows.length > 0 && (
        <>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>№</th>
                  <th>Destination IP</th>
                  <th>Source IP</th>
                  <th>Предупреждение</th>
                  <th>Критичность</th>
                  <th>Изменить критичность</th>
                  <th className="num">Запросов</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row, i) => (
                  <tr key={row.source_ip}>
                    <td>{i + 1}</td>
                    <td className="mono">
                      {row.destination_ips.map((ip) => (
                        <div key={ip}>{ip}</div>
                      ))}
                    </td>
                    <td className="mono">{row.source_ip}</td>
                    <td>{row.warning ?? '—'}</td>
                    <td>
                      <span className={RISK_BADGE[row.priority]}>{row.priority}</span>
                    </td>
                    <td>
                      <select className="input" value={changes[row.report_id] ?? ''}
                              onChange={(e) => setChanges({ ...changes, [row.report_id]: e.target.value })}>
                        <option value="">— выбрать —</option>
                        {meta.risk_levels.map((level) => (
                          <option key={level} value={level}>
                            {level}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="num">{row.requests}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <button className="btn btn-success" disabled={!changedCount || saving} onClick={save}>
            {saving ? 'Сохранение…' : `Сохранить изменения${changedCount ? ` (${changedCount})` : ''}`}
          </button>
        </>
      )}
    </>
  );
}
