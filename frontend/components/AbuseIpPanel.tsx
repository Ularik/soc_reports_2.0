'use client';

import { useEffect, useRef, useState } from 'react';
import { ApiError, apiGet, qs } from '@/lib/api';
import { countryName, formatDateTime } from '@/lib/format';
import type { AbuseIpAttribute, AbuseIpCheck } from '@/lib/types';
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

function scoreBadge(score: number): string {
  if (score >= 75) return 'badge badge-critical';
  if (score >= 25) return 'badge badge-high';
  if (score > 0) return 'badge badge-medium';
  return 'badge badge-ok';
}

/**
 * Репутация IP в AbuseIPDB (кнопка «Проверить» у source IP). Запрос идёт через бэкенд — ключ API в браузер не попадает.
 * onUseCountry — подставить страну из AbuseIPDB в форму (кнопка показывается, если страна отличается).
 * onAddAttributes — вызывается после каждой успешной проверки: результат отдельными атрибутами (result.attributes).
 * onAddTags — добавить в форму теги категорий жалоб (result.category_tags); currentTags — уже выбранные теги.
 */
export default function AbuseIpPanel({
  request,
  currentCountry,
  onUseCountry,
  onAddAttributes,
  currentTags,
  onAddTags,
  onClose,
}: {
  request: AbuseIpRequest;
  currentCountry?: string;
  onUseCountry?: (code: string) => void;
  onAddAttributes?: (attributes: AbuseIpAttribute[]) => void;
  currentTags?: string[];
  onAddTags?: (tags: string[]) => void;
  onClose: () => void;
}) {
  const { meta } = useApp();
  const [state, setState] = useState<State>({ kind: 'loading' });
  // последний колбэк без перезапуска проверки при каждой перерисовке формы
  const addAttributes = useRef(onAddAttributes);
  useEffect(() => {
    addAttributes.current = onAddAttributes;
  });

  useEffect(() => {
    const controller = new AbortController();
    setState({ kind: 'loading' });
    apiGet<AbuseIpCheck>(`/ip-check/abuseipdb${qs({ ip: request.ip })}`, controller.signal)
      .then((result) => {
        setState({ kind: 'done', result });
        addAttributes.current?.(result.attributes);
      })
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
  const newTags = result ? result.category_tags.map((c) => c.tag).filter((t) => !currentTags?.includes(t)) : [];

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
            {result.category_tags.length > 0 && (
              <div className="small" style={{ marginTop: '0.4rem' }}>
                <div className="muted">Категории жалоб{onAddTags ? ' (клик — добавить тег)' : ''}:</div>
                <div className="tag-presets" style={{ marginTop: '0.25rem' }}>
                  {result.category_tags.map(({ tag, count }) => {
                    const added = currentTags?.includes(tag) ?? false;
                    const label = `${tag.slice(tag.indexOf(':') + 1)} · ${count}`;
                    return onAddTags ? (
                      <button key={tag} type="button" className={`tag tag-preset${added ? ' is-on' : ''}`}
                              disabled={added} title={added ? 'Тег уже добавлен' : `Добавить тег ${tag}`}
                              onClick={() => onAddTags([tag])}>
                        {label}
                      </button>
                    ) : (
                      <span key={tag} className="tag">{label}</span>
                    );
                  })}
                </div>
              </div>
            )}
            <div className="actions" style={{ marginTop: '0.6rem' }}>
              {onAddTags && newTags.length > 1 && (
                <button type="button" className="btn btn-outline btn-sm" onClick={() => onAddTags(newTags)}>
                  Добавить все теги ({newTags.length})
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
