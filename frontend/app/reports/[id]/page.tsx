'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { ApiError, apiGet, downloadFile } from '@/lib/api';
import { RISK_BADGE, countryName, formatDateTime, ipPort } from '@/lib/format';
import type { Report } from '@/lib/types';
import { useApp } from '@/components/AppProvider';
import SendActions from '@/components/SendActions';

export default function ReportDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { meta } = useApp();
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    apiGet<Report>(`/reports/${id}`)
      .then(setReport)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Не удалось загрузить отчёт'));
  }, [id]);

  if (error) return <div className="alert alert-error">{error}</div>;
  if (!report) return <p className="muted">Загрузка…</p>;

  const rows: [string, React.ReactNode][] = [
    ['Инцидент', report.incident_id ? <Link href={`/incidents/${report.incident_id}`}>#{report.incident_id}</Link> : null],
    ['Организация', report.organization?.name_ru],
    ['Пользователь', report.user?.display_name],
    ['Тип угрозы', report.attack_type],
    ['Страна', report.country ? `${countryName(report.country)} (${report.country})` : null],
    ['Источник', <span className="mono">{report.source_ip}</span>],
    ['Адрес назначения', <span className="mono">{ipPort(report.destination_ip, report.destination_port)}</span>],
    ['Средство обнаружения', report.detection_tool],
    ...(report.cve ? [['CVE', report.cve] as [string, React.ReactNode]] : []),
    ...(report.host ? [['Host', report.host] as [string, React.ReactNode]] : []),
    ['Краткое описание', report.short_description],
    ['Методы атаки', report.methods],
    ['Протоколы и порты', report.protocols_ports],
    ['Критичность', <span className={RISK_BADGE[report.risk_assessment]}>{report.risk_assessment}</span>],
    ['Потенциальные последствия', report.potential_impact],
    [report.host && !report.payload ? 'Payload' : 'Data',
     report.data_or_payload ? <pre className="pre">{report.data_or_payload}</pre> : null],
    ...(report.payload ? [['Payload', <pre className="pre">{report.payload}</pre>] as [string, React.ReactNode]] : []),
    ['Реагирование', report.response_actions],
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
