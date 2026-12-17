'use client';

import { useEffect, useState } from 'react';
import { ApiError, apiGet, qs } from '@/lib/api';
import { countryName, formatDateTime } from '@/lib/format';
import type { AbuseIpCheck } from '@/lib/types';
import { useApp } from './AppProvider';

/** Запрос проверки: n меняется при каждом нажатии «Проверить», чтобы повторная проверка того же IP шла заново. */
export interface AbuseIpRequest {
  ip: string;
  n: number;
}

type State =
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'done'; result: AbuseIpCheck };

/** Атрибут из результата проверки (тип, значение, комментарий) — как в withAttributes. */
export type AbuseAttribute = { type: string; value: string; comment: string };

/**
 * Результат проверки отдельными атрибутами: оценка, жалобы, страна, провайдер, тип использования, хосты, ссылка.
 * Пустые поля пропускаются; Tor и белый список — в комментарии оценки.
 */
export function abuseAttributes(result: AbuseIpCheck, timeZone: string): AbuseAttribute[] {
  const source = `AbuseIPDB, ${result.ip}`;
  const flags = [result.is_tor && 'Tor', result.is_whitelisted && 'в белом списке'].filter(Boolean).join(', ');
  const attributes: AbuseAttribute[] = [
    { type: 'abuse-score', value: String(result.abuse_confidence_score), comment: flags ? `${source}: ${flags}` : source },
    {
      type: 'abuse-reports',
      value: `${result.total_reports} жалоб от ${result.num_distinct_users} источников за ${result.max_age_days} дн.`,
      comment: result.last_reported_at
        ? `${source}, последняя: ${formatDateTime(result.last_reported_at, timeZone)}`
        : source,
    },
  ];
  if (result.country_code) attributes.push({ type: 'country', value: result.country_code, comment: source });
  if (result.isp) attributes.push({ type: 'isp', value: result.isp, comment: source });
  if (result.domain) attributes.push({ type: 'isp-domain', value: result.domain, comment: source });
  if (result.usage_type) attributes.push({ type: 'usage-type', value: result.usage_type, comment: source });
  for (const host of result.hostnames) attributes.push({ type: 'hostname', value: host, comment: source });
  attributes.push({ type: 'link', value: result.url, comment: source });
  return attributes;
}

function scoreBadge(score: number): string {
  if (score >= 75) return 'badge badge-critical';
  if (score >= 25) return 'badge badge-high';
  if (score > 0) return 'badge badge-medium';
  return 'badge badge-ok';
}

/**
 * Репутация IP в AbuseIPDB (кнопка «Проверить» у source IP). Запрос идёт через бэкенд — ключ API в браузер не попадает.
 * onUseCountry — подставить страну из AbuseIPDB в форму (кнопка показывается, если страна отличается).
 * onAddAttributes — добавить результат проверки атрибутами формы (abuseAttributes).
 */
export default function AbuseIpPanel({
  request,
  currentCountry,
  onUseCountry,
  onAddAttributes,
  onClose,
}: {
  request: AbuseIpRequest;
  currentCountry?: string;
  onUseCountry?: (code: string) => void;
  onAddAttributes?: (attributes: AbuseAttribute[]) => void;
  onClose: () => void;
}) {
  const { meta } = useApp();
  const [state, setState] = useState<State>({ kind: 'loading' });

  useEffect(() => {
    const controller = new AbortController();
    setState({ kind: 'loading' });
    apiGet<AbuseIpCheck>(`/ip-check/abuseipdb${qs({ ip: request.ip })}`, controller.signal)
      .then((result) => setState({ kind: 'done', result }))
      .catch((err) => {
        if (controller.signal.aborted) return;
        setState({
          kind: 'error',
          message: err instanceof ApiError ? err.message : 'Не удалось выполнить проверку: сервер недоступен',
        });
      });
    return () => controller.abort();
  }, [request.ip, request.n]);

  const result = state.kind === 'done' ? state.result : null;
  const canUseCountry =
    result?.country_code && onUseCountry && result.country_code !== (currentCountry ?? '').trim().toUpperCase();

  return (
    <div className="card">
      <div className="card-header row-between">
        <span>AbuseIPDB: {request.ip}</span>
        <span className="actions">
          {state.kind === 'loading' && <span className="badge badge-muted">…</span>}
          {state.kind === 'error' && <span className="badge badge-critical">!</span>}
          {result && (
            <span className={scoreBadge(result.abuse_confidence_score)} title="Abuse Confidence Score">
              {result.abuse_confidence_score}%
            </span>
          )}
          <button type="button" className="btn btn-link btn-sm" onClick={onClose} aria-label="Закрыть">
            ✕
          </button>
        </span>
      </div>
      <div className="card-body">
        {state.kind === 'loading' && <p className="muted">Проверка…</p>}
        {state.kind === 'error' && <p className="muted">{state.message}</p>}
        {result && (
          <>
            <Row label="Уверенность во вредоносности" value={`${result.abuse_confidence_score}%`} />
            <Row
              label={`Жалоб за ${result.max_age_days} дн.`}
              value={`${result.total_reports} (источников: ${result.num_distinct_users})`}
            />
            <Row
              label="Последняя жалоба"
              value={result.last_reported_at ? formatDateTime(result.last_reported_at, meta.time_zone) : 'нет'}
            />
            <Row
              label="Страна"
              value={result.country_code ? `${result.country_code} — ${result.country_name || countryName(result.country_code)}` : ''}
            />
            <Row label="Провайдер" value={result.isp ?? ''} />
            <Row label="Тип использования" value={result.usage_type ?? ''} />
            <Row label="Домен" value={result.domain ?? ''} />
            {result.hostnames.length > 0 && <Row label="Хосты" value={result.hostnames.join(', ')} />}
            {(result.is_tor || result.is_whitelisted) && (
              <div className="actions small" style={{ marginTop: '0.4rem' }}>
                {result.is_tor && <span className="badge badge-high">Tor</span>}
                {result.is_whitelisted && <span className="badge badge-ok">В белом списке</span>}
              </div>
            )}
            <div className="actions" style={{ marginTop: '0.6rem' }}>
              {onAddAttributes && (
                <button type="button" className="btn btn-outline btn-sm"
                        title="Оценка, жалобы, страна, провайдер и его домен, тип использования, хосты и ссылка — отдельными атрибутами"
                        onClick={() => onAddAttributes(abuseAttributes(result, meta.time_zone))}>
                  Добавить атрибутами
                </button>
              )}
              {canUseCountry && (
                <button type="button" className="btn btn-outline btn-sm"
                        onClick={() => onUseCountry?.(result.country_code as string)}>
                  Подставить страну {result.country_code}
                </button>
              )}
              <a href={result.url} target="_blank" rel="noopener noreferrer" className="btn btn-link btn-sm">
                Открыть на abuseipdb.com ↗
              </a>
            </div>
          </>
        )}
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
