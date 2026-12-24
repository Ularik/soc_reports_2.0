'use client';

import { useState } from 'react';
import { ApiError, apiSend } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { Report, ReportSendResult } from '@/lib/types';
import { useApp } from './AppProvider';

type SendState = Pick<Report, 'id' | 'database_gov_sent_at' | 'cert_gov_sent_at'>;

const TARGETS = [
  { key: 'database-gov', field: 'database_gov_sent_at', label: 'База киберугроз', hint: 'IP источника и CVE' },
  { key: 'cert-gov', field: 'cert_gov_sent_at', label: 'CERT', hint: 'PDF-отчёт в cert.gov.kg' },
] as const;

/**
 * Отправка отчёта во внешние сервисы по кнопке: «Единая база киберугроз» и cert.gov.kg.
 * Повторная отправка безопасна (сервисы обновляют запись), поэтому кнопка доступна и после отправки.
 */
export default function SendActions({
  report,
  onSent,
  compact = false,
  prominent = false,
}: {
  report: SendState;
  onSent: (report: Report) => void;
  compact?: boolean;
  /** крупные кнопки; ещё не отправленное — основным цветом */
  prominent?: boolean;
}) {
  const { meta, notify } = useApp();
  const [busy, setBusy] = useState<string | null>(null);

  async function send(key: string) {
    setBusy(key);
    try {
      const result = await apiSend<ReportSendResult>('POST', `/reports/${report.id}/send/${key}`);
      notify(result.notices);
      onSent(result.report);
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось отправить: сервер недоступен' });
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className={compact ? 'send-actions send-actions-compact' : 'send-actions'}>
      {TARGETS.map((t) => {
        const sentAt = report[t.field];
        const sentText = sentAt ? `отправлено ${formatDateTime(sentAt, meta.time_zone)}` : 'не отправлено';
        return (
          <div key={t.key} className="send-row">
            <button
              type="button"
              className={prominent ? `btn ${sentAt ? 'btn-outline' : 'btn-primary'}` : 'btn btn-outline btn-sm'}
              disabled={busy !== null}
              title={`${t.hint}. ${sentAt ? 'Отправить повторно (запись обновится)' : 'Отправить'}`}
              onClick={() => send(t.key)}
            >
              {busy === t.key ? 'Отправка…' : `${sentAt ? '↻' : '→'} ${t.label}`}
            </button>
            <span className={sentAt ? 'badge badge-ok' : 'badge badge-muted'} title={sentText}>
              {sentAt ? (compact ? '✓' : `✓ ${formatDateTime(sentAt, meta.time_zone)}`) : 'не отправлено'}
            </span>
          </div>
        );
      })}
    </div>
  );
}
