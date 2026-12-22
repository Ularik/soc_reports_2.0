'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ApiError, FIELD_LABELS, apiGet, apiSend, downloadFile } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { IncidentDetail, Organization, ReportCreated, ReportPrefill } from '@/lib/types';
import AbuseIpPanel, { type AbuseIpRequest } from './AbuseIpPanel';
import { useApp } from './AppProvider';
import AttackTypeField from './AttackTypeField';
import AttributeRows, {
  type AttributeRow,
  attributeValue,
  attributesPayload,
  filledAttributeRows,
  newAttributeRow,
  withAttributeErrors,
  withAbuseAttributes,
  withAttributeValue,
  withAttributes,
  withPrefillAttributes,
} from './AttributeRows';
import Field from './Field';
import LastReportPanel from './LastReportPanel';
import SameIpPanel from './SameIpPanel';
import TagInput from './TagInput';

// ключевые поля отчёта; комментарий, Data, страна, CVE, хост, payload, URL, хэши… — атрибутами (как у инцидента)
const EMPTY = {
  detection_date: '',
  organization_id: '',
  attack_type: '',
  source_ip: '',
  destination_ip: '',
  destination_port: '',
  detection_tool: '',
  risk_assessment: 'Низкая',
};

// страна нужна базе киберугроз (IP без страны не отправляется), CVE и комментарий — базе сигнатур
const initialRows = (): AttributeRow[] => [
  newAttributeRow('country'), newAttributeRow('vulnerability'), newAttributeRow('comment'),
];

type FormState = typeof EMPTY;
type FieldName = keyof FormState;

// совпадают с обязательными полями ReportCreate на бэкенде
const REQUIRED_FIELDS: FieldName[] = [
  'detection_date',
  'organization_id',
  'source_ip',
  'destination_ip',
  'detection_tool',
];

function validateRequired(form: FormState): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const name of REQUIRED_FIELDS) {
    if (!form[name].trim()) errors[name] = 'Обязательное поле.';
  }
  return errors;
}

/** Ключевые поля инцидента -> начальные значения формы отчёта к нему (дата — последняя активность инцидента). */
function fromIncident(incident: IncidentDetail, timeZone: string): FormState {
  return {
    ...EMPTY,
    detection_date: formatDateTime(incident.last_seen, timeZone),
    organization_id: incident.organization ? String(incident.organization.id) : '',
    source_ip: incident.source_ip,
    destination_ip: incident.destination_ip,
    destination_port: incident.destination_port === null ? '' : String(incident.destination_port),
    attack_type: incident.attack_type ?? '',
    detection_tool: incident.detection_tool,
    risk_assessment: incident.severity,
  };
}

/** Атрибуты инцидента -> строки формы (комментарий, Data, CVE, страна, payload, IP других отчётов…).
 *  Собственные IP инцидента уже в ключевых полях формы — строками не дублируются. */
function incidentRows(incident: IncidentDetail): AttributeRow[] {
  const isKeyIp = (type: string, value: string) =>
    (type === 'ip-src' && value === incident.source_ip) || (type === 'ip-dst' && value === incident.destination_ip);
  return withAttributes(initialRows(), incident.attributes.filter((a) => !isKeyIp(a.type, a.value)));
}

/**
 * Отчёт гибридный, как инцидент: ключевые поля (по ним он группируется в инцидент) и атрибуты.
 * Обязательны только ключевые поля, всё остальное — необязательные атрибуты (комментарий, Data, CVE…).
 * Тип угрозы необязателен; выбранный из подсказок, он заполняет форму данными последнего отчёта или инцидента
 *   с тем же типом (средство, критичность, комментарий, Data, CVE/payload/URL…, теги) — вместо шаблонов.
 * Без incident — новый отчёт: попадает в подходящий инцидент, сразу отправляется в базу киберугроз,
 *   скачивается PDF (и отправляется в CERT).
 * С incident — отчёт к этому инциденту (из его карточки): ключевые поля, дата и атрибуты берутся из инцидента,
 *   так что отчёт можно сохранить сразу; ничего не отправляется и не скачивается — отправка кнопками
 *   на странице инцидента.
 */
export default function ReportForm({ incident }: { incident?: IncidentDetail }) {
  const router = useRouter();
  const { meta, user, notify } = useApp();
  const [form, setForm] = useState<FormState>(() => (incident ? fromIncident(incident, meta.time_zone) : EMPTY));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [rows, setRows] = useState<AttributeRow[]>(() => (incident ? incidentRows(incident) : initialRows()));
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  // отчёт к инциденту: теги инцидента (при сохранении список заменяет их — удалённый здесь тег уйдёт)
  const [tags, setTags] = useState<string[]>(() => (incident ? incident.tags.map((t) => t.name) : []));
  const [saving, setSaving] = useState(false);
  const [sameIpRefresh, setSameIpRefresh] = useState(0);
  const [lastResult, setLastResult] = useState<ReportCreated | null>(null);
  const [abuseCheck, setAbuseCheck] = useState<AbuseIpRequest | null>(null);

  // «Проверить» у источника угрозы: репутация IP в AbuseIPDB
  function checkSourceIp() {
    const ip = form.source_ip.trim();
    if (!ip) {
      setErrors((e) => ({ ...e, source_ip: 'Введите IP для проверки.' }));
      document.getElementById('source_ip')?.focus();
      return;
    }
    setAbuseCheck((prev) => ({ ip, n: (prev?.n ?? 0) + 1 }));
  }

  useEffect(() => {
    apiGet<Organization[]>('/organizations').then(setOrganizations).catch(() => undefined);
  }, []);

  function set(name: FieldName, value: string) {
    setForm((f) => ({ ...f, [name]: value }));
    if (errors[name]) setErrors((e) => ({ ...e, [name]: '' }));
  }

  // Подставляет данные прошлого отчёта/инцидента; в отчёте к инциденту средство и критичность остаются от инцидента.
  function applyPrefill(p: ReportPrefill) {
    setForm((f) => {
      const next = { ...f };
      if (!incident) {
        if (p.detection_tool) next.detection_tool = p.detection_tool;
        next.risk_assessment = p.risk_assessment;
      }
      return next;
    });
    setRows((list) => withPrefillAttributes(list, p.attributes));
    setTags((list) => [...list, ...p.tags.filter((t) => !list.includes(t))]);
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
    // пустые строки атрибутов не отправляем
    const filled = filledAttributeRows(rows);
    setSaving(true);
    const what = 'отчет';
    const { organization_id, ...rest } = form;
    const body = {
      ...rest,
      organization_id: Number(organization_id),
      attributes: attributesPayload(filled),
      destination_port: form.destination_port.trim() || null,
      tags,
      ...(incident ? { incident_id: incident.id, auto_send: false, replace_tags: true } : {}),
    };
    try {
      if (incident) {
        const result = await apiSend<ReportCreated>('POST', '/reports', body);
        notify(result.notices);
        router.push(`/incidents/${incident.id}`);
        return;
      }
      const result = await apiSend<ReportCreated>('POST', '/reports', body);
      notify(result.notices);
      downloadFile(`/reports/${result.report.id}/pdf`);
      setLastResult(result);
      setForm(EMPTY);
      setRows(initialRows());
      setTags([]);
      setErrors({});
      setAbuseCheck(null);
      // заодно перечитываются подсказки типа угрозы
      setSameIpRefresh((n) => n + 1);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      if (err instanceof ApiError) {
        const fieldErrors = { ...err.fieldErrors };
        // ошибка значения атрибута — у своей строки
        setRows((list) => withAttributeErrors(list, filled, err, fieldErrors));
        setErrors(fieldErrors);
        notify({ level: 'error', text: `Не удалось создать ${what}. ${err.message}` });
      } else {
        notify({ level: 'error', text: `Не удалось создать ${what}: сервер недоступен` });
      }
    } finally {
      setSaving(false);
    }
  }

  const input = (name: FieldName, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <input
      id={name}
      className="input"
      value={form[name]}
      onChange={(e) => set(name, e.target.value)}
      {...props}
    />
  );

  return (
    <div className="layout-with-aside">
      <div className="card">
        <div className="card-header card-header-primary">
          <h2>{incident ? `Новый отчёт к инциденту #${incident.id}` : 'Создание нового отчета'}</h2>
        </div>
        {incident && (
          <p className="hint form-note">
            {incident.title}. Отчёт в CERT и запись в базу киберугроз автоматически не отправляются — их можно
            отправить кнопками на странице инцидента.
          </p>
        )}
        <form className="card-body form-grid" onSubmit={submit} noValidate>
          <Field label="Пользователь" htmlFor="user">
            <input id="user" className="input" value={user?.display_name ?? ''} readOnly disabled />
          </Field>

          <AttackTypeField label="Тип угрозы" value={form.attack_type} error={errors.attack_type}
                           onChange={(value) => set('attack_type', value)} onPrefill={applyPrefill}
                           resetKey={sameIpRefresh} />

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
                    disabled={Boolean(incident?.organization)}
                    title={incident?.organization ? 'Организация инцидента' : undefined}
                    onChange={(e) => set('organization_id', e.target.value)}>
              <option value="">— выбрать —</option>
              {organizations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name_ru}
                </option>
              ))}
            </select>
          </Field>

          <Field label="Источник угрозы" htmlFor="source_ip" error={errors.source_ip} required>
            <div className="input-group">
              {input('source_ip', { required: true, placeholder: 'IPv4 или IPv6' })}
              <button type="button" className="btn btn-outline" onClick={checkSourceIp}
                      title="Проверить репутацию IP в AbuseIPDB">
                Проверить
              </button>
            </div>
          </Field>

          <Field label="Адрес назначения" htmlFor="destination_ip" error={errors.destination_ip} required>
            {input('destination_ip', { required: true, placeholder: 'IPv4 или IPv6' })}
          </Field>

          <Field label="Порт назначения" htmlFor="destination_port" error={errors.destination_port}
                 hint="Например 443 или 443/tcp">
            {input('destination_port', { inputMode: 'numeric', maxLength: 12, placeholder: '0–65535' })}
          </Field>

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

          <Field label="Теги инцидента" htmlFor="tags" error={errors.tags}
                 hint="Enter или запятая — добавить тег">
            <TagInput id="tags" value={tags} onChange={(next) => {
              setTags(next);
              if (errors.tags) setErrors((e) => ({ ...e, tags: '' }));
            }} />
          </Field>

          <AttributeRows rows={rows} onChange={setRows}
                         hint={'Комментарий (описание атаки и реагирование), Data, страна, CVE, хост, payload, URL, хэши… '
                               + 'Все необязательны. Несколько CVE можно ввести в одну строку через запятую. В базу '
                               + 'сигнатур уходят CVE с комментарием и payload (или Data). Пустые строки не сохраняются.'} />

          <div className="span-2 center">
            <button type="submit" className="btn btn-primary btn-wide" disabled={saving}>
              {saving ? 'Сохранение…' : 'Сохранить отчет'}
            </button>
          </div>
        </form>
      </div>

      <aside className="aside-stack">
        {lastResult && <LastReportPanel result={lastResult} onClose={() => setLastResult(null)} />}
        {abuseCheck && (
          <AbuseIpPanel
            request={abuseCheck}
            currentCountry={attributeValue(rows, 'country')}
            onUseCountry={(code) => setRows((list) => withAttributeValue(list, 'country', code))}
            onAddAttributes={(attributes) => {
              setRows((list) => withAbuseAttributes(list, attributes));
              notify({ level: 'success', text: 'Результат проверки AbuseIPDB добавлен в атрибуты' });
            }}
            currentTags={tags}
            onAddTags={(names) => setTags((list) => [...list, ...names.filter((t) => !list.includes(t))])}
            onClose={() => setAbuseCheck(null)}
          />
        )}
        <SameIpPanel ip={form.source_ip} refreshKey={sameIpRefresh} />
      </aside>
    </div>
  );
}
