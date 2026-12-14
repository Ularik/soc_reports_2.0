'use client';

import { useEffect, useMemo, useState } from 'react';
import { ApiError, FIELD_LABELS, apiGet, apiSend, downloadFile } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { Notice, Organization, Pattern, Report } from '@/lib/types';
import { useApp } from './AppProvider';
import Field from './Field';
import SameIpPanel from './SameIpPanel';

const EMPTY = {
  detection_date: '',
  country: '',
  organization_id: '',
  pattern: '',
  attack_type: '',
  source_ip: '',
  destination_ip: '',
  detection_tool: '',
  cve: '',
  host: '',
  short_description: '',
  methods: '',
  protocols_ports: '',
  potential_impact: '',
  risk_assessment: 'Низкая',
  data_or_payload: '',
  response_actions: '',
};

type FormState = typeof EMPTY;
type FieldName = keyof FormState;

// совпадают с обязательными полями ReportCreate на бэкенде
const REQUIRED_FIELDS: FieldName[] = [
  'detection_date',
  'organization_id',
  'source_ip',
  'destination_ip',
  'detection_tool',
  'short_description',
];

function validateRequired(form: FormState): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const name of REQUIRED_FIELDS) {
    if (!form[name].trim()) errors[name] = 'Обязательное поле.';
  }
  return errors;
}

export default function ReportForm() {
  const { meta, user, notify } = useApp();
  const [form, setForm] = useState<FormState>(EMPTY);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [patterns, setPatterns] = useState<Pattern[]>([]);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [saving, setSaving] = useState(false);
  const [sameIpRefresh, setSameIpRefresh] = useState(0);

  useEffect(() => {
    apiGet<Organization[]>('/organizations').then(setOrganizations).catch(() => undefined);
    loadPatterns();
  }, []);

  function loadPatterns() {
    apiGet<Pattern[]>('/patterns').then(setPatterns).catch(() => undefined);
  }

  const patternByName = useMemo(() => new Map(patterns.map((p) => [p.name, p])), [patterns]);
  const selectedPattern = patternByName.get(form.pattern.trim());

  function set(name: FieldName, value: string) {
    setForm((f) => ({ ...f, [name]: value }));
    if (errors[name]) setErrors((e) => ({ ...e, [name]: '' }));
  }

  // выбор шаблона заполняет поля атаки
  function changePattern(value: string) {
    const pattern = patternByName.get(value.trim());
    setForm((f) =>
      pattern
        ? {
            ...f,
            pattern: value,
            country: pattern.country || f.country,
            short_description: pattern.description || '',
            attack_type: pattern.attack_type || '',
            methods: pattern.methods || '',
            protocols_ports: pattern.protocols_ports || '',
            detection_tool: pattern.detection_tool?.trim() || '',
            risk_assessment: pattern.risk_assessment || 'Низкая',
            potential_impact: pattern.potential_impact || '',
            data_or_payload: pattern.data_or_payload || '',
            response_actions: pattern.response_actions || '',
          }
        : { ...f, pattern: value },
    );
  }

  // «Реагирование»: автонумерация строк
  function responseFocus() {
    if (!form.response_actions.trim()) set('response_actions', '1) ');
  }

  function responseKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key !== 'Enter' || e.shiftKey) return;
    e.preventDefault();
    const textarea = e.currentTarget;
    const value = `${form.response_actions}\n${form.response_actions.split('\n').length + 1}) `;
    set('response_actions', value);
    requestAnimationFrame(() => {
      textarea.selectionStart = textarea.selectionEnd = value.length;
    });
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const requiredErrors = validateRequired(form);
    const missing = Object.keys(requiredErrors);
    if (missing.length) {
      setErrors(requiredErrors);
      notify({
        level: 'error',
        text: `Заполните обязательные поля: ${missing.map((f) => FIELD_LABELS[f] ?? f).join(', ')}`,
      });
      document.getElementById(missing[0])?.focus();
      return;
    }
    setSaving(true);
    const patternName = form.pattern.trim();
    const { pattern: _pattern, organization_id, ...rest } = form;
    const body = {
      ...rest,
      organization_id: Number(organization_id),
      pattern_id: selectedPattern ? selectedPattern.id : null,
      pattern_name: selectedPattern ? '' : patternName,
      // поле скрыто для выбранного средства обнаружения — не отправляем
      cve: showHost ? '' : form.cve,
      host: showHost ? form.host : '',
    };
    try {
      const result = await apiSend<{ report: Report; notices: Notice[] }>('POST', '/reports', body);
      notify(result.notices);
      downloadFile(`/reports/${result.report.id}/pdf`);
      setForm(EMPTY);
      setErrors({});
      setSameIpRefresh((n) => n + 1);
      if (!selectedPattern && patternName) loadPatterns();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      if (err instanceof ApiError) {
        const fieldErrors = { ...err.fieldErrors };
        const patternError = fieldErrors.pattern_id || fieldErrors.pattern_name;
        if (patternError) fieldErrors.pattern = patternError;
        setErrors(fieldErrors);
        notify({ level: 'error', text: `Не удалось создать отчет. ${err.message}` });
      } else {
        notify({ level: 'error', text: 'Не удалось создать отчет: сервер недоступен' });
      }
    } finally {
      setSaving(false);
    }
  }

  const showHost = form.detection_tool === 'WAF';

  const input = (name: FieldName, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <input
      id={name}
      className="input"
      value={form[name]}
      onChange={(e) => set(name, e.target.value)}
      {...props}
    />
  );

  const textarea = (name: FieldName, props: React.TextareaHTMLAttributes<HTMLTextAreaElement> = {}) => (
    <textarea
      id={name}
      className="input"
      rows={2}
      value={form[name]}
      onChange={(e) => set(name, e.target.value)}
      {...props}
    />
  );

  return (
    <div className="layout-with-aside">
      <div className="card">
        <div className="card-header card-header-primary">
          <h2>Создание нового отчета</h2>
        </div>
        <form className="card-body form-grid" onSubmit={submit} noValidate>
          <Field label="Пользователь" htmlFor="user">
            <input id="user" className="input" value={user?.display_name ?? ''} readOnly disabled />
          </Field>

          <Field label="Шаблон" htmlFor="pattern" error={errors.pattern}
                 hint={form.pattern.trim() && !selectedPattern ? 'Будет создан новый шаблон' : undefined}>
            <input
              id="pattern"
              className="input"
              list="patterns-list"
              placeholder="Выберите или введите шаблон"
              autoComplete="off"
              value={form.pattern}
              onChange={(e) => changePattern(e.target.value)}
            />
            <datalist id="patterns-list">
              {patterns.map((p) => (
                <option key={p.id} value={p.name} />
              ))}
            </datalist>
          </Field>

          <Field label="Страна" htmlFor="country" error={errors.country} hint="Код страны, например RU">
            {input('country', { maxLength: 100 })}
          </Field>

          <Field label="Дата и время выявления угрозы" htmlFor="detection_date" error={errors.detection_date} required
                 hint={`Часовой пояс: ${meta.time_zone}`}>
            <div className="input-group">
              {input('detection_date', { placeholder: 'ГГГГ/ММ/ДД чч:мм:сс', required: true })}
              <button type="button" className="btn btn-outline"
                      onClick={() => set('detection_date', formatDateTime(new Date(), meta.time_zone))}>
                Сейчас
              </button>
            </div>
          </Field>

          <Field label="Организация" htmlFor="organization_id" error={errors.organization_id} required>
            <select id="organization_id" className="input" value={form.organization_id}
                    onChange={(e) => set('organization_id', e.target.value)}>
              <option value="">— выбрать —</option>
              {organizations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name_ru}
                </option>
              ))}
            </select>
          </Field>

          <Field label="Тип угрозы" htmlFor="attack_type" error={errors.attack_type}>
            {input('attack_type', { maxLength: 100 })}
          </Field>

          <Field label="Источник угрозы" htmlFor="source_ip" error={errors.source_ip} required>
            {input('source_ip', { required: true, placeholder: 'IPv4 или IPv6' })}
          </Field>

          <Field label="Адрес назначения" htmlFor="destination_ip" error={errors.destination_ip} required>
            {input('destination_ip', { required: true, placeholder: 'IPv4 или IPv6' })}
          </Field>

          {showHost ? (
            <Field label="Host" htmlFor="host" error={errors.host}>
              {input('host', { maxLength: 50 })}
            </Field>
          ) : (
            <Field label="CVE" htmlFor="cve" error={errors.cve} hint="Несколько — через запятую">
              {input('cve', { maxLength: 50 })}
            </Field>
          )}

          <Field label="Средство обнаружения" htmlFor="detection_tool" error={errors.detection_tool} required>
            <select id="detection_tool" className="input" value={form.detection_tool} required
                    onChange={(e) => set('detection_tool', e.target.value)}>
              <option value="">— выбрать —</option>
              {meta.detection_tools.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
          </Field>

          <Field label="Краткое описание" htmlFor="short_description" error={errors.short_description} wide required>
            {textarea('short_description', { required: true, rows: 3 })}
          </Field>

          <Field label="Методы атаки" htmlFor="methods" error={errors.methods}>
            {input('methods', { maxLength: 200 })}
          </Field>

          <Field label="Протоколы и порты" htmlFor="protocols_ports" error={errors.protocols_ports}>
            {input('protocols_ports', { maxLength: 200 })}
          </Field>

          <Field label="Потенциальные последствия" htmlFor="potential_impact" error={errors.potential_impact} wide>
            {textarea('potential_impact')}
          </Field>

          <Field label="Критичность" htmlFor="risk_assessment" error={errors.risk_assessment}>
            <select id="risk_assessment" className="input" value={form.risk_assessment}
                    onChange={(e) => set('risk_assessment', e.target.value)}>
              {meta.risk_levels.map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
            </select>
          </Field>
          <div className="field" />

          <Field label={showHost ? 'Payload' : 'Data'} htmlFor="data_or_payload" error={errors.data_or_payload} wide>
            {textarea('data_or_payload', { rows: 3, className: 'input mono' })}
          </Field>

          <Field label="Реагирование на инцидент" htmlFor="response_actions" error={errors.response_actions} wide>
            {textarea('response_actions', { rows: 3, onFocus: responseFocus, onKeyDown: responseKeyDown })}
          </Field>

          <div className="span-2 center">
            <button type="submit" className="btn btn-primary btn-wide" disabled={saving}>
              {saving ? 'Сохранение…' : 'Сохранить отчет'}
            </button>
          </div>
        </form>
      </div>

      <aside>
        <SameIpPanel ip={form.source_ip} refreshKey={sameIpRefresh} />
      </aside>
    </div>
  );
}
