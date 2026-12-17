'use client';

import Link from 'next/link';
import { useRef, useState } from 'react';
import { ApiError, apiSend } from '@/lib/api';
import type { AttributeType, IncidentAttribute, IncidentAttributes } from '@/lib/types';
import { useApp } from './AppProvider';

const EMPTY = { type: '', value: '', comment: '' };

/**
 * Атрибуты инцидента (аналог Attribute в MISP): значения из отчётов и добавленные вручную.
 * Галочка «Корреляция» — сравнивать ли значение с другими инцидентами (в MISP — Disable correlation),
 * «IDS» — флаг to_ids в MISP.
 */
export default function IncidentAttributesCard({
  incidentId,
  sourceIp,
  attributes,
  types,
  onChange,
}: {
  incidentId: number;
  sourceIp: string;
  attributes: IncidentAttribute[];
  types: AttributeType[];
  onChange: (result: IncidentAttributes) => void;
}) {
  const { notify } = useApp();
  const [form, setForm] = useState(EMPTY);
  const [valueError, setValueError] = useState('');
  const [busy, setBusy] = useState(false);
  // редактируемый комментарий: {id атрибута, текст}
  const [editing, setEditing] = useState<{ id: number; comment: string } | null>(null);
  // Enter сохраняет и блокирует поле -> оно теряет фокус -> onBlur; второй запрос не нужен
  const savingComment = useRef(false);
  const base = `/incidents/${incidentId}/attributes`;

  async function run(action: () => Promise<IncidentAttributes>, success?: string) {
    setBusy(true);
    try {
      onChange(await action());
      if (success) notify({ level: 'success', text: success });
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.fieldErrors.value) setValueError(err.fieldErrors.value);
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Сервер недоступен' });
      return false;
    } finally {
      setBusy(false);
    }
  }

  const toggle = (a: IncidentAttribute, changes: Partial<Pick<IncidentAttribute, 'to_ids' | 'disable_correlation'>>) =>
    run(() => apiSend<IncidentAttributes>('PATCH', `${base}/${a.id}`, changes));

  async function saveComment() {
    if (!editing || savingComment.current) return;
    const attribute = attributes.find((a) => a.id === editing.id);
    const comment = editing.comment.trim();
    if (!attribute || comment === attribute.comment) {
      setEditing(null);
      return;
    }
    savingComment.current = true;
    try {
      const ok = await run(() => apiSend<IncidentAttributes>('PATCH', `${base}/${editing.id}`, { comment }),
                           'Комментарий сохранён');
      if (ok) setEditing(null);
    } finally {
      savingComment.current = false;
    }
  }

  function commentKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Enter') {
      e.preventDefault();
      saveComment();
    } else if (e.key === 'Escape') {
      setEditing(null);
    }
  }

  // проверка IP источника в AbuseIPDB: результат сохраняется атрибутами (прежние из проверки заменяются)
  const checkAbuseIp = () =>
    run(() => apiSend<IncidentAttributes>('POST', `/incidents/${incidentId}/abuseipdb`),
        `Результат проверки ${sourceIp} в AbuseIPDB добавлен в атрибуты`);

  const remove = (a: IncidentAttribute) =>
    run(() => apiSend<IncidentAttributes>('DELETE', `${base}/${a.id}`), `Атрибут «${a.label}: ${a.value}» удалён`);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    setValueError('');
    const ok = await run(() => apiSend<IncidentAttributes>('POST', base, form), 'Атрибут добавлен');
    if (ok) setForm((f) => ({ ...EMPTY, type: f.type }));
  }

  return (
    <section className="card">
      <div className="card-header row-between">
        <span>Атрибуты ({attributes.length})</span>
        <button type="button" className="btn btn-outline btn-sm" disabled={busy} onClick={checkAbuseIp}
                title="Проверить IP источника в AbuseIPDB и сохранить результат атрибутами (прежние из проверки заменяются)">
          Проверить в AbuseIPDB
        </button>
      </div>
      <div className="table-wrap">
        <table className="table table-compact">
          <thead>
            <tr>
              <th>Тип</th>
              <th>Значение</th>
              <th>Комментарий</th>
              <th className="center" title="Флаг to_ids в MISP">IDS</th>
              <th className="center" title="Сравнивать с другими инцидентами (в MISP — Disable correlation)">
                Корреляция
              </th>
              <th>Источник</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {attributes.map((a) => (
              <tr key={a.id}>
                <td className="nowrap">{a.label}</td>
                <td><div className="mono clamp attribute-value" title={a.value}>{a.value}</div></td>
                <td className="small attribute-comment">
                  {editing?.id === a.id ? (
                    <input className="input input-sm" value={editing.comment} maxLength={1000} autoFocus
                           disabled={busy} aria-label="Комментарий"
                           onChange={(e) => setEditing({ id: a.id, comment: e.target.value })}
                           onKeyDown={commentKeyDown} onBlur={saveComment} />
                  ) : (
                    <button type="button" className="comment-edit" disabled={busy}
                            title="Изменить комментарий (Enter — сохранить, Esc — отмена)"
                            onClick={() => setEditing({ id: a.id, comment: a.comment })}>
                      {a.comment || <span className="muted">добавить…</span>}
                      <span className="comment-edit-icon" aria-hidden="true">✎</span>
                    </button>
                  )}
                </td>
                <td className="center">
                  <input type="checkbox" checked={a.to_ids} disabled={busy}
                         aria-label="IDS" onChange={() => toggle(a, { to_ids: !a.to_ids })} />
                </td>
                <td className="center">
                  <input type="checkbox" checked={!a.disable_correlation} disabled={busy} aria-label="Корреляция"
                         onChange={() => toggle(a, { disable_correlation: !a.disable_correlation })} />
                </td>
                <td className="nowrap small">
                  {a.report_id ? <Link href={`/reports/${a.report_id}`}>отчёт #{a.report_id}</Link>
                    : <span className="muted">вручную</span>}
                </td>
                <td>
                  <button type="button" className="btn btn-danger-link small" disabled={busy}
                          title="Удалить атрибут" onClick={() => remove(a)}>×</button>
                </td>
              </tr>
            ))}
            {!attributes.length && (
              <tr>
                <td colSpan={7} className="center muted">Атрибутов нет</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <form className="card-body attribute-form" onSubmit={add}>
        <select className="input" value={form.type} required aria-label="Тип атрибута"
                onChange={(e) => setForm((f) => ({ ...f, type: e.target.value }))}>
          <option value="">— тип —</option>
          {types.map((t) => (
            <option key={t.name} value={t.name}>{t.label}</option>
          ))}
        </select>
        <div className="attribute-form-value">
          <input className="input mono" placeholder="Значение" value={form.value} required aria-label="Значение"
                 onChange={(e) => { setForm((f) => ({ ...f, value: e.target.value })); setValueError(''); }} />
          {valueError && <div className="field-error small">{valueError}</div>}
        </div>
        <input className="input" placeholder="Комментарий" value={form.comment} maxLength={1000}
               aria-label="Комментарий" onChange={(e) => setForm((f) => ({ ...f, comment: e.target.value }))} />
        <button type="submit" className="btn btn-primary" disabled={busy || !form.type || !form.value.trim()}>
          Добавить
        </button>
      </form>
    </section>
  );
}
