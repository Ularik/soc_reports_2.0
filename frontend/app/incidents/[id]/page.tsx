'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { ApiError, apiGet, apiSend } from '@/lib/api';
import { RISK_BADGE, formatDateTime, ipPort } from '@/lib/format';
import type {
  AttributeType,
  Incident,
  IncidentAttributes,
  IncidentDetail,
  IncidentSendResult,
  Report,
} from '@/lib/types';
import { useApp } from '@/components/AppProvider';
import CorrelationList from '@/components/CorrelationList';
import IncidentAttributesCard from '@/components/IncidentAttributesCard';
import SendActions from '@/components/SendActions';
import TagInput from '@/components/TagInput';
import IocCard, { iocCandidates } from '@/components/IocCard';
import ThreatListCard from '@/components/ThreatListCard';

export default function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { meta, user, notify } = useApp();
  const canDelete = Boolean(user?.is_staff || user?.is_superuser);
  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [error, setError] = useState('');
  const [title, setTitle] = useState('');
  const [editingTitle, setEditingTitle] = useState(false);
  const [tags, setTags] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [attributeTypes, setAttributeTypes] = useState<AttributeType[]>([]);
  const [savingFields, setSavingFields] = useState(false);
  const [sendingMisp, setSendingMisp] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteReports, setDeleteReports] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    apiGet<IncidentDetail>(`/incidents/${id}`)
      .then((data) => {
        setIncident(data);
        setTitle(data.title);
        setTags(data.tags.map((t) => t.name));
      })
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Не удалось загрузить инцидент'));
  }, [id]);

  useEffect(() => {
    apiGet<AttributeType[]>('/attribute-types').then(setAttributeTypes).catch(() => undefined);
  }, []);

  if (error) return <div className="alert alert-error">{error}</div>;
  if (!incident) return <p className="muted">Загрузка…</p>;

  // PATCH/PUT возвращают инцидент без отчётов и корреляций — их сохраняем
  const merge = (updated: Incident) => setIncident((prev) => (prev ? { ...prev, ...updated } : prev));

  // после отправки кнопкой обновляем время отправки у отчёта в таблице
  const reportSent = (updated: Report) =>
    setIncident((prev) => prev && {
      ...prev,
      reports: prev.reports.map((r) => (r.id === updated.id
        ? { ...r, database_gov_sent_at: updated.database_gov_sent_at, cert_gov_sent_at: updated.cert_gov_sent_at }
        : r)),
    });
  const unsent = incident.reports.filter((r) => !r.database_gov_sent_at || !r.cert_gov_sent_at).length;

  async function save(changes: Partial<Pick<Incident, 'title' | 'status' | 'severity'>>, message: string) {
    setSaving(true);
    try {
      merge(await apiSend<Incident>('PATCH', `/incidents/${id}`, changes));
      notify({ level: 'success', text: message });
      return true;
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось сохранить' });
      return false;
    } finally {
      setSaving(false);
    }
  }

  async function saveTitle(e: React.FormEvent) {
    e.preventDefault();
    if (await save({ title }, 'Название сохранено')) setEditingTitle(false);
  }

  async function saveTags() {
    setSaving(true);
    try {
      const updated = await apiSend<Incident>('PUT', `/incidents/${id}/tags`, { tags });
      merge(updated);
      setTags(updated.tags.map((t) => t.name));
      notify({ level: 'success', text: 'Теги сохранены' });
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось сохранить теги' });
    } finally {
      setSaving(false);
    }
  }

  // атрибуты изменились: ответ содержит их, галочки полей и пересчитанные совпадения
  const attributesChanged = (updated: IncidentAttributes) =>
    setIncident((prev) => prev && { ...prev, ...updated });

  async function saveFields(fields: Record<string, boolean> | null, message: string) {
    setSavingFields(true);
    try {
      attributesChanged(await apiSend<IncidentAttributes>('PUT', `/incidents/${id}/correlation-fields`, { fields }));
      notify({ level: 'success', text: message });
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось сохранить' });
    } finally {
      setSavingFields(false);
    }
  }

  async function sendToMisp() {
    setSendingMisp(true);
    try {
      const result = await apiSend<IncidentSendResult>('POST', `/incidents/${id}/send/misp`);
      merge(result.incident);
      notify(result.notices);
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось отправить в MISP' });
    } finally {
      setSendingMisp(false);
    }
  }

  async function removeIncident() {
    setDeleting(true);
    try {
      await apiSend('DELETE', `/incidents/${id}${deleteReports ? '?with_reports=true' : ''}`);
      notify({ level: 'success', text: `Инцидент #${id} удалён` });
      router.push('/incidents');
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось удалить инцидент' });
      setDeleting(false);
    }
  }

  const tagsChanged = tags.join('\n') !== incident.tags.map((t) => t.name).join('\n');
  const tz = meta.time_zone;

  const rows: [string, React.ReactNode][] = [
    ['UUID', <span className="mono">{incident.uuid}</span>],
    ['Организация', incident.organization?.name_ru],
    ['Тип угрозы', incident.attack_type],
    ['Источник', <span className="mono">{incident.source_ip}</span>],
    ['Назначение', <span className="mono">{ipPort(incident.destination_ip, incident.destination_port)}</span>],
    ['Средство обнаружения', incident.detection_tool],
    ['Первый раз', formatDateTime(incident.first_seen, tz)],
    ['Последний раз', formatDateTime(incident.last_seen, tz)],
    ['Отчётов', incident.reports_count],
    ['Создан', formatDateTime(incident.created_at, tz)],
  ];

  return (
    <>
      <div className="row-between">
        {editingTitle ? (
          <form className="input-group title-form" onSubmit={saveTitle}>
            <input className="input" value={title} maxLength={255} autoFocus required
                   onChange={(e) => setTitle(e.target.value)} />
            <button type="submit" className="btn btn-primary" disabled={saving || !title.trim()}>Сохранить</button>
            <button type="button" className="btn btn-outline"
                    onClick={() => { setTitle(incident.title); setEditingTitle(false); }}>
              Отмена
            </button>
          </form>
        ) : (
          <h1>
            Инцидент #{incident.id}: {incident.title}{' '}
            <button type="button" className="btn btn-link small" onClick={() => setEditingTitle(true)}>
              изменить
            </button>
          </h1>
        )}
        <div className="actions">
          <button className="btn btn-outline" onClick={() => router.back()}>← Назад</button>
          <Link href={`/incidents/${incident.id}/report`} className="btn btn-outline"
                title="Отчёт к этому инциденту: ключевые поля заполнены, автоматически не отправляется">
            + Отчёт
          </Link>
          <button
            className="btn btn-primary"
            disabled={sendingMisp}
            title={incident.misp_sent_at
              ? 'Отправить повторно: событие в MISP обновится'
              : 'Создать событие в MISP (корреляция атрибутов — по галочкам инцидента)'}
            onClick={sendToMisp}
          >
            {sendingMisp ? 'Отправка…' : `${incident.misp_sent_at ? '↻' : '→'} MISP`}
          </button>
          <span className={incident.misp_sent_at ? 'badge badge-ok align-center' : 'badge badge-muted align-center'}>
            {incident.misp_sent_at ? `MISP: ${formatDateTime(incident.misp_sent_at, tz)}` : 'В MISP не отправлен'}
          </span>
          {canDelete && (
            <button className="btn btn-danger" disabled={deleting || confirmDelete}
                    onClick={() => { setDeleteReports(false); setConfirmDelete(true); }}>
              Удалить
            </button>
          )}
        </div>
      </div>

      {confirmDelete && (
        <div className="alert alert-error">
          <p style={{ marginTop: 0 }}>
            <strong>Удалить инцидент #{incident.id}?</strong> Атрибуты и теги инцидента будут удалены
            {incident.misp_sent_at ? '; событие в MISP останется' : ''}.
          </p>
          {incident.reports.length > 0 && (
            <label className="checkbox">
              <input type="checkbox" checked={deleteReports} disabled={deleting}
                     onChange={(e) => setDeleteReports(e.target.checked)} />
              <span>
                Удалить также отчёты ({incident.reports.length}); иначе они останутся без инцидента
              </span>
            </label>
          )}
          <div className="actions" style={{ marginTop: '0.75rem' }}>
            <button className="btn btn-danger" disabled={deleting} onClick={removeIncident}>
              {deleting ? 'Удаление…' : 'Удалить'}
            </button>
            <button className="btn btn-outline" disabled={deleting} onClick={() => setConfirmDelete(false)}>
              Отмена
            </button>
          </div>
        </div>
      )}

      <div className="layout-with-aside">
        <div>
          <div className="card">
            <div className="card-body form-grid">
              <label className="field">
                <span>Статус</span>
                <select className="input" value={incident.status} disabled={saving}
                        onChange={(e) => save({ status: e.target.value as Incident['status'] }, 'Статус изменён')}>
                  {meta.incident_statuses.map((s) => (
                    <option key={s.value} value={s.value}>{s.label}</option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>Критичность</span>
                <select className="input" value={incident.severity} disabled={saving}
                        onChange={(e) => save({ severity: e.target.value as Incident['severity'] },
                                              'Критичность изменена')}>
                  {meta.risk_levels.map((level) => (
                    <option key={level} value={level}>{level}</option>
                  ))}
                </select>
              </label>
              <div className="field span-2">
                <label htmlFor="incident-tags">Теги</label>
                <div className="input-group align-start">
                  <TagInput id="incident-tags" value={tags} onChange={setTags} />
                  <button type="button" className="btn btn-primary" disabled={saving || !tagsChanged}
                          onClick={saveTags}>
                    Сохранить
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div className="card">
            <dl className="details">
              {rows.map(([label, value]) => (
                <div key={label} className="details-row">
                  <dt>{label}</dt>
                  <dd>{value === null || value === undefined || value === '' ? '—' : value}</dd>
                </div>
              ))}
            </dl>
          </div>

          <IncidentAttributesCard incidentId={incident.id} sourceIp={incident.source_ip} attributes={incident.attributes}
                                  types={attributeTypes} onChange={attributesChanged} />

          <ThreatListCard
            cves={incident.attributes.filter((a) => a.type === 'vulnerability').map((a) => a.value)}
            comment={incident.reports[0]?.comment ?? ''}
          />

          <IocCard candidates={iocCandidates(incident.source_ip, incident.attributes)} risk={incident.severity}
                   comment={incident.attack_type ?? ''} firstSeen={incident.first_seen} lastSeen={incident.last_seen} />

          <section className="card">
            <div className="card-header row-between">
              <span>Отчёты ({incident.reports.length})</span>
              {unsent > 0 && (
                <span className="hint">
                  Не отправлено во внешние сервисы: {unsent}. Отправка — кнопками в колонке «Отправка».
                </span>
              )}
            </div>
            <div className="table-wrap">
              <table className="table table-compact">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Выявлено</th>
                    <th>Источник</th>
                    <th>Назначение</th>
                    <th>Средство</th>
                    <th>Критичность</th>
                    <th>Комментарий</th>
                    <th>Отправка</th>
                  </tr>
                </thead>
                <tbody>
                  {incident.reports.map((r) => (
                    <tr key={r.id}>
                      <td><Link href={`/reports/${r.id}`}>{r.id}</Link></td>
                      <td className="nowrap">{formatDateTime(r.detection_date, tz)}</td>
                      <td className="mono">{r.source_ip}</td>
                      <td className="mono">{ipPort(r.destination_ip, r.destination_port)}</td>
                      <td>{r.detection_tool}</td>
                      <td><span className={RISK_BADGE[r.risk_assessment]}>{r.risk_assessment}</span></td>
                      <td><div className="clamp">{r.comment}</div></td>
                      <td><SendActions report={r} onSent={reportSent} compact /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>

        <aside>
          <div className="card sticky">
            <div className="card-header row-between">
              <span>Корреляции</span>
              <span className={incident.correlations.length ? 'badge badge-medium' : 'badge badge-ok'}>
                {incident.correlations.length}
              </span>
            </div>
            <div className="card-body correlation-fields">
              <div className="row-between small strong">
                <span>Корреляция по полям</span>
                {incident.correlation_fields.some((f) => f.custom) && (
                  <button type="button" className="btn btn-link small" disabled={savingFields}
                          onClick={() => saveFields(null, 'Корреляция по полям сброшена к справочникам')}>
                    сбросить
                  </button>
                )}
              </div>
              <div className="checkbox-list">
                {incident.correlation_fields.map((f) => (
                  <label key={f.type} className="checkbox"
                         title={f.mixed ? 'Коррелирует часть атрибутов этого типа' : undefined}>
                    <input type="checkbox" checked={f.enabled} disabled={savingFields}
                           ref={(el) => { if (el) el.indeterminate = f.mixed; }}
                           onChange={() => saveFields({ [f.type]: !f.enabled },
                                                      `${f.label}: корреляция ${f.enabled ? 'выключена' : 'включена'}`)} />
                    <span>{f.label}</span>
                    {f.custom && f.enabled !== f.default && <span className="muted small">(не как в справочниках)</span>}
                  </label>
                ))}
              </div>
              <p className="hint" style={{ margin: 0 }}>
                Галочка поля переключает все атрибуты этого типа в инциденте и действует на атрибуты из новых
                отчётов; отдельные атрибуты — в таблице атрибутов. Совпадение засчитывается, если корреляция включена
                у обоих инцидентов; IP источника сравнивается и с IP назначения. Значения по умолчанию — в{' '}
                <Link href="/directories#correlation">справочниках</Link>.
              </p>
            </div>
            <div className="card-body scroll-y">
              <CorrelationList items={incident.correlations} />
            </div>
          </div>
        </aside>
      </div>
    </>
  );
}
