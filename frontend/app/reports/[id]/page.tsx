'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { ApiError, apiGet, apiSend, downloadFile } from '@/lib/api';
import { RISK_BADGE, countryName, formatDateTime, ipPort } from '@/lib/format';
import type { Report } from '@/lib/types';
import { useApp } from '@/components/AppProvider';
import SendActions from '@/components/SendActions';
import IocCard, { iocCandidates } from '@/components/IocCard';
import ThreatListCard from '@/components/ThreatListCard';

export default function ReportDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { meta, user, notify } = useApp();
  const canDelete = Boolean(user?.is_staff || user?.is_superuser);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState('');
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    apiGet<Report>(`/reports/${id}`)
      .then(setReport)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Не удалось загрузить отчёт'));
  }, [id]);

  if (error) return <div className="alert alert-error">{error}</div>;
  if (!report) return <p className="muted">Загрузка…</p>;

  async function remove() {
    if (!report) return;
    const where = report.incident_id ? ` Инцидент #${report.incident_id} останется.` : '';
    if (!window.confirm(`Удалить отчёт #${report.id}?${where} Отправленное во внешние сервисы там не удалится.`)) return;
    setDeleting(true);
    try {
      await apiSend('DELETE', `/reports/${report.id}`);
      notify({ level: 'success', text: `Отчёт #${report.id} удалён` });
      router.push(report.incident_id ? `/incidents/${report.incident_id}` : '/reports');
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось удалить отчёт' });
      setDeleting(false);
    }
  }

  const values = (type: string) => report.attributes.filter((a) => a.type === type).map((a) => a.value);
  const countries = values('country');
  const hosts = values('hostname');
  const payload = values('payload').join('\n');
  const data = values('data').join('\n');
  // атрибуты со своим местом в карточке; остальные (URL, хэши, домены…) — строкой на тип
  const placed = new Set(['country', 'hostname', 'vulnerability', 'payload', 'data', 'comment']);
  const other = new Map<string, string[]>();
  for (const a of report.attributes) {
    if (!placed.has(a.type)) other.set(a.label, [...(other.get(a.label) ?? []), a.value]);
  }

  const rows: [string, React.ReactNode][] = [
    ['Инцидент', report.incident_id ? <Link href={`/incidents/${report.incident_id}`}>#{report.incident_id}</Link> : null],
    ['Организация', report.organization?.name_ru],
    ['Пользователь', report.user?.display_name],
    ['Тип угрозы', report.attack_type],
    ['Страна', countries.map((c) => `${countryName(c)} (${c})`).join(', ')],
    ['Источник', <span className="mono">{report.source_ip}</span>],
    ['Адрес назначения', <span className="mono">{ipPort(report.destination_ip, report.destination_port)}</span>],
    ['Средство обнаружения', report.detection_tool],
    ...(values('vulnerability').length
      ? [['CVE', values('vulnerability').join(', ')] as [string, React.ReactNode]] : []),
    ...(hosts.length ? [['Host', hosts.join(', ')] as [string, React.ReactNode]] : []),
    ['Критичность', <span className={RISK_BADGE[report.risk_assessment]}>{report.risk_assessment}</span>],
    ...(payload ? [['Payload', <pre className="pre">{payload}</pre>] as [string, React.ReactNode]] : []),
    ...(data ? [['Data', <pre className="pre">{data}</pre>] as [string, React.ReactNode]] : []),
    ...[...other].map(([label, list]) => [label, <span className="mono">{list.join('\n')}</span>] as [string, React.ReactNode]),
    ['Комментарий', values('comment').join('\n\n')],
    ['Создан', formatDateTime(report.created_date, meta.time_zone)],
  ];

  return (
    <>
      <div className="row-between">
        <h1>
          Отчет #{report.id} от {formatDateTime(report.detection_date, meta.time_zone)}
        </h1>
        <div className="actions">
          <button className="btn btn-outline" onClick={() => router.back()}>← Назад</button>
          <button className="btn btn-primary" onClick={() => downloadFile(`/reports/${report.id}/pdf`)}>
            Скачать PDF
          </button>
          {canDelete && (
            <button className="btn btn-danger" disabled={deleting} onClick={remove}>
              {deleting ? 'Удаление…' : 'Удалить'}
            </button>
          )}
        </div>
      </div>
      <div className="card">
        <div className="card-header row-between">
          <span>Отправка во внешние сервисы</span>
          {!report.auto_send && <span className="hint">Отчёт инцидента, созданного напрямую: отправляется только вручную</span>}
        </div>
        <div className="card-body">
          <SendActions report={report} onSent={setReport} />
        </div>
      </div>
      <ThreatListCard cves={values('vulnerability')} comment={values('comment').join('\n\n')} />
      <IocCard candidates={iocCandidates(report.source_ip, report.attributes)} risk={report.risk_assessment}
               comment={report.attack_type ?? ''} firstSeen={report.detection_date} lastSeen={report.detection_date} />
      <div className="card">
        <dl className="details">
          {rows.map(([label, value]) => (
            <div key={label} className="details-row">
              <dt>{label}</dt>
              <dd className="pre-line">{value || '—'}</dd>
            </div>
          ))}
        </dl>
      </div>
    </>
  );
}
