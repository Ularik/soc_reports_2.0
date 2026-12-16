'use client';

import Link from 'next/link';
import type { ReportCreated } from '@/lib/types';
import CorrelationList from './CorrelationList';

/** Итог сохранения отчёта: в какой инцидент он попал и с чем коррелирует. */
export default function LastReportPanel({ result, onClose }: { result: ReportCreated; onClose: () => void }) {
  const { report, incident, incident_created: created, correlations } = result;
  return (
    <div className="card">
      <div className="card-header row-between">
        <span>Отчёт #{report.id} сохранён</span>
        <button type="button" className="toast-close" aria-label="Скрыть" onClick={onClose}>×</button>
      </div>
      <div className="card-body">
        <p className="small" style={{ margin: '0 0 0.75rem' }}>
          {created ? 'Создан инцидент ' : 'Добавлен к инциденту '}
          <Link href={`/incidents/${incident.id}`} className="strong">#{incident.id}</Link>
          {!created && <span className="muted"> (отчётов: {incident.reports_count})</span>}
          <br />
          <span className="muted">{incident.title}</span>
        </p>
        <div className="row-between small strong" style={{ marginBottom: '0.5rem' }}>
          <span>Корреляции</span>
          <span className={correlations.length ? 'badge badge-medium' : 'badge badge-ok'}>{correlations.length}</span>
        </div>
        <div className="scroll-y-sm">
          <CorrelationList items={correlations} />
        </div>
      </div>
    </div>
  );
}
