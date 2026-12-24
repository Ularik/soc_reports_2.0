'use client';

import { useState } from 'react';
import { ApiError, apiGet, apiSend } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { DatabaseGovSendResult, IocOptions, RiskLevel } from '@/lib/types';
import { useApp } from './AppProvider';
import Field from './Field';

/** Значение инцидента, которое можно отправить как IOC: наш тип атрибута и значение */
export type IocCandidate = { type: string; value: string };

// типы атрибутов, которые предлагаются как IOC: индикаторы атакующей стороны (адрес назначения — наш узел)
const IOC_ATTRIBUTE_TYPES = ['ip-src', 'domain', 'hostname', 'url', 'md5', 'sha1', 'sha256', 'sha512', 'email-src'];

/** Кандидаты в IOC: IP источника и подходящие атрибуты, без повторов */
export function iocCandidates(sourceIp: string, attributes: IocCandidate[]): IocCandidate[] {
  const seen = new Set<string>();
  return [{ type: 'ip-src', value: sourceIp }, ...attributes]
    .filter((a) => IOC_ATTRIBUTE_TYPES.includes(a.type))
    .filter((a) => {
      const key = `${a.type}:${a.value.toLowerCase()}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
}

type Form = {
  ioc_type: string;
  value: string;
  threat_type: string;
  severity: string;
  source: string;
  comment: string;
  first_seen: string;
  last_seen: string;
};

const SEVERITY: Record<RiskLevel, string> = {
  Критическая: 'critical',
  Высокая: 'high',
  Средняя: 'medium',
  Низкая: 'low',
};

const IP_RE = /^[\d.]+$|:/;

/** Тип IOC сервиса для нашего атрибута — по названию из справочника сервиса (без учёта регистра) */
function iocTypeFor(candidate: IocCandidate, options: IocOptions): string {
  const { type, value } = candidate;
  let wanted: string[] = [];
  if (type === 'ip-src' || type === 'ip-dst' || (type === 'hostname' && IP_RE.test(value))) {
    wanted = value.includes(':') ? ['IPv6'] : ['IPv4'];
  } else if (type === 'domain' || type === 'hostname') {
    wanted = ['domain', 'hostname'];
  } else if (type === 'url') {
    wanted = ['URL'];
  } else if (['md5', 'sha1', 'sha256', 'sha512', 'email-src'].includes(type)) {
    wanted = [type.replace('-src', '')];
  }
  const found = options.ioc_types.find((t) => wanted.some((w) => w.toLowerCase() === t.name.toLowerCase()));
  return found?.name ?? '';
}

/**
 * Новый IOC в «Единой базе киберугроз»: тип и тип угрозы — из справочников сервиса, значение — из атрибутов
 * инцидента или вручную. IOC своей организации с той же парой тип + значение сервис обновляет.
 */
export default function IocCard({
  candidates,
  risk,
  comment,
  firstSeen,
  lastSeen,
}: {
  candidates: IocCandidate[];
  risk: RiskLevel;
  comment: string;
  firstSeen: string;
  lastSeen: string;
}) {
  const { meta, notify } = useApp();
  const [options, setOptions] = useState<IocOptions | null>(null);
  const [loading, setLoading] = useState(false);
  const [form, setForm] = useState<Form | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [sending, setSending] = useState(false);

  const set = (field: keyof Form, value: string) => setForm((prev) => prev && { ...prev, [field]: value });

  function pick(candidate: IocCandidate, opts: IocOptions) {
    setForm((prev) => prev && { ...prev, value: candidate.value, ioc_type: iocTypeFor(candidate, opts) });
  }

  async function start() {
    setLoading(true);
    try {
      // справочники пополняются в админке сервиса — берём свежие при каждом открытии
      const opts = await apiGet<IocOptions>('/database-gov/ioc-options');
      setOptions(opts);
      const first = candidates[0];
      setForm({
        ioc_type: first ? iocTypeFor(first, opts) : '',
        value: first?.value ?? '',
        threat_type: '',
        severity: SEVERITY[risk] ?? 'medium',
        source: 'SOC',
        comment,
        first_seen: formatDateTime(firstSeen, meta.time_zone),
        last_seen: formatDateTime(lastSeen, meta.time_zone),
      });
      setErrors({});
    } catch (err) {
      notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось загрузить справочники IOC' });
    } finally {
      setLoading(false);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!form) return;
    const missing: Record<string, string> = {};
    if (!form.ioc_type) missing.ioc_type = 'Выберите тип';
    if (!form.value.trim()) missing.value = 'Обязательное поле';
    setErrors(missing);
    if (Object.keys(missing).length) return;

    setSending(true);
    try {
      const result = await apiSend<DatabaseGovSendResult>('POST', '/database-gov/ioc', form);
      notify(result.notices);
      if (result.notices.every((n) => n.level === 'success')) setForm(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrors(err.fieldErrors);
        notify({ level: 'error', text: err.message });
      } else {
        notify({ level: 'error', text: 'Не удалось отправить: сервер недоступен' });
      }
    } finally {
      setSending(false);
    }
  }

  const threatHint = options?.threat_types.find((t) => t.name === form?.threat_type)?.description;

  return (
    <div className="card">
      <div className="card-header row-between">
        <span>База IOC: новый индикатор</span>
        {!form && (
          <button type="button" className="btn btn-outline btn-sm" disabled={loading} onClick={start}
                  title="IOC в базе киберугроз: IP, домен, URL, хэш…">
            {loading ? 'Загрузка…' : '+ IOC'}
          </button>
        )}
      </div>
      {form && options && (
        <form className="card-body form-grid" onSubmit={submit} noValidate>
          {candidates.length > 0 && (
            <Field label="Из инцидента" htmlFor="ioc-candidate" wide hint="Подставляет тип и значение">
              <select id="ioc-candidate" className="input" value=""
                      onChange={(e) => e.target.value && pick(candidates[Number(e.target.value)], options)}>
                <option value="">— выбрать значение —</option>
                {candidates.map((c, i) => (
                  <option key={`${c.type}:${c.value}`} value={i}>{c.value} ({c.type})</option>
                ))}
              </select>
            </Field>
          )}
          <Field label="Тип IOC" htmlFor="ioc-type" error={errors.ioc_type} required>
            <select id="ioc-type" className="input" value={form.ioc_type}
                    onChange={(e) => set('ioc_type', e.target.value)}>
              <option value="">— выбрать —</option>
              {options.ioc_types.map((t) => <option key={t.name} value={t.name}>{t.name}</option>)}
            </select>
          </Field>
          <Field label="Значение" htmlFor="ioc-value" error={errors.value} required
                 hint="Проверяется по формату типа">
            <input id="ioc-value" className="input mono" value={form.value}
                   onChange={(e) => set('value', e.target.value)} />
          </Field>
          <Field label="Тип угрозы" htmlFor="ioc-threat" error={errors.threat_type} hint={threatHint || undefined}>
            <select id="ioc-threat" className="input" value={form.threat_type}
                    onChange={(e) => set('threat_type', e.target.value)}>
              <option value="">— не указан —</option>
              {options.threat_types.map((t) => <option key={t.name} value={t.name}>{t.name}</option>)}
            </select>
          </Field>
          <Field label="Критичность" htmlFor="ioc-severity" error={errors.severity} required>
            <select id="ioc-severity" className="input" value={form.severity}
                    onChange={(e) => set('severity', e.target.value)}>
              {options.severities.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
            </select>
          </Field>
          <Field label="Первое обнаружение" htmlFor="ioc-first" error={errors.first_seen}
                 hint={`ГГГГ/ММ/ДД чч:мм:сс, ${meta.time_zone}`}>
            <input id="ioc-first" className="input" value={form.first_seen}
                   onChange={(e) => set('first_seen', e.target.value)} />
          </Field>
          <Field label="Последнее обнаружение" htmlFor="ioc-last" error={errors.last_seen}>
            <input id="ioc-last" className="input" value={form.last_seen}
                   onChange={(e) => set('last_seen', e.target.value)} />
          </Field>
          <Field label="Источник" htmlFor="ioc-source" error={errors.source} hint="SOC, MISP, CERT…">
            <input id="ioc-source" className="input" maxLength={255} value={form.source}
                   onChange={(e) => set('source', e.target.value)} />
          </Field>
          <Field label="Комментарий" htmlFor="ioc-comment" error={errors.comment} wide
                 hint="Основание, доказательства, оговорки">
            <textarea id="ioc-comment" className="input" rows={3} value={form.comment}
                      onChange={(e) => set('comment', e.target.value)} />
          </Field>
          <div className="actions span-2">
            <button type="submit" className="btn btn-primary" disabled={sending}>
              {sending ? 'Отправка…' : 'Отправить IOC'}
            </button>
            <button type="button" className="btn btn-outline" disabled={sending} onClick={() => setForm(null)}>
              Отмена
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
