'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ApiError, FIELD_LABELS, apiGet, apiSend } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { IncidentAttributes, IncidentShort, Notice, Organization, ReportPrefill } from '@/lib/types';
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
  withPrefillAttributes,
} from './AttributeRows';
import Field from './Field';
import SimilarIncidentsPanel from './SimilarIncidentsPanel';
import TagInput from './TagInput';

const EMPTY = {
  organization_id: '',
  detection_date: '',
  source_ip: '',
  destination_ip: '',
  destination_port: '',
  attack_type: '',
  detection_tool: '',
  severity: 'Низкая',
  title: '',
};
type FormState = typeof EMPTY;
type FieldName = keyof FormState;

const REQUIRED: FieldName[] = ['organization_id', 'detection_date', 'source_ip', 'destination_ip', 'detection_tool'];

interface IncidentCreated extends IncidentAttributes {
  incident: IncidentShort;
  notices: Notice[];
}

/**
 * Новый инцидент напрямую: только ключевые поля (по ним группируются отчёты и строится список),
 * всё остальное — атрибутами (CVE, хост, страна, payload, URL, хэши…). Отчёт не создаётся и ничего
 * не отправляется: отчёт добавляется из карточки инцидента, отправка — кнопками.
 * Тип атаки из подсказок заполняет форму данными последнего отчёта или инцидента с этим типом
 * (средство, критичность, комментарий, Data, CVE/payload/URL…, теги) — как в форме отчёта.
 */
export default function IncidentForm() {
  const router = useRouter();
  const { meta, notify } = useApp();
  const [form, setForm] = useState<FormState>(EMPTY);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [tags, setTags] = useState<string[]>([]);
  const [rows, setRows] = useState<AttributeRow[]>(() => [newAttributeRow('vulnerability')]);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [saving, setSaving] = useState(false);
  const [abuseCheck, setAbuseCheck] = useState<AbuseIpRequest | null>(null);

  // «Проверить» у IP источника: репутация в AbuseIPDB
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

  // данные прошлого отчёта/инцидента с тем же типом атаки: средство, критичность, атрибуты, теги
  function applyPrefill(p: ReportPrefill) {
    setForm((f) => ({ ...f, detection_tool: p.detection_tool || f.detection_tool, severity: p.risk_assessment }));
    setRows((list) => withPrefillAttributes(list, p.attributes));
    setTags((list) => [...list, ...p.tags.filter((t) => !list.includes(t))]);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const missing = REQUIRED.filter((name) => !form[name].trim());
    if (missing.length) {
      setErrors(Object.fromEntries(missing.map((name) => [name, 'Обязательное поле.'])));
      notify({ level: 'error', text: `Заполните обязательные поля: ${missing.map((f) => FIELD_LABELS[f] ?? f).join(', ')}` });
      document.getElementById(missing[0])?.focus();
      return;
    }
    // пустые строки атрибутов не отправляем
    const filled = filledAttributeRows(rows);
    setSaving(true);
    try {
      const result = await apiSend<IncidentCreated>('POST', '/incidents', {
        ...form,
        organization_id: Number(form.organization_id),
        destination_port: form.destination_port.trim() || null,
        tags,
        attributes: attributesPayload(filled),
      });
      notify(result.notices);
      router.push(`/incidents/${result.incident.id}`);
    } catch (err) {
      if (err instanceof ApiError) {
        const fieldErrors = { ...err.fieldErrors };
        // ошибка значения атрибута — у своей строки
        setRows((list) => withAttributeErrors(list, filled, err, fieldErrors));
        setErrors(fieldErrors);
        notify({ level: 'error', text: `Не удалось создать инцидент. ${err.message}` });
      } else {
        notify({ level: 'error', text: 'Не удалось создать инцидент: сервер недоступен' });
      }
    } finally {
      setSaving(false);
    }
  }

  const input = (name: FieldName, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <input id={name} className="input" value={form[name]} onChange={(e) => set(name, e.target.value)} {...props} />
  );

  return (
    <div className="layout-with-aside">
      <div className="card">
        <div className="card-header card-header-primary">
          <h2>Создание инцидента</h2>
        </div>
        <p className="hint form-note">
          Только ключевые поля инцидента — остальное (комментарий, CVE, хост, страна, payload, URL, хэши…) добавьте
          атрибутами.
          Отчёт можно добавить позже из карточки инцидента; во внешние сервисы автоматически ничего не отправляется.
        </p>
        <form className="card-body form-grid" onSubmit={submit} noValidate>
          <Field label="Организация" htmlFor="organization_id" error={errors.organization_id} required>
            <select id="organization_id" className="input" value={form.organization_id}
                    onChange={(e) => set('organization_id', e.target.value)}>
              <option value="">— выбрать —</option>
              {organizations.map((o) => (
                <option key={o.id} value={o.id}>{o.name_ru}</option>
              ))}
            </select>
          </Field>

          <Field label="Дата и время выявления" htmlFor="detection_date" error={errors.detection_date} required
                 hint={`Часовой пояс: ${meta.time_zone}`}>
            <div className="input-group">
              {input('detection_date', { placeholder: 'ГГГГ/ММ/ДД чч:мм:сс' })}
              <button type="button" className="btn btn-outline"
                      onClick={() => set('detection_date', formatDateTime(new Date(), meta.time_zone))}>
                Сейчас
              </button>
            </div>
          </Field>

          <Field label="IP источника" htmlFor="source_ip" error={errors.source_ip} required>
            <div className="input-group">
              {input('source_ip', { placeholder: 'IPv4 или IPv6' })}
              <button type="button" className="btn btn-outline" onClick={checkSourceIp}
                      title="Проверить репутацию IP в AbuseIPDB">
                Проверить
              </button>
            </div>
          </Field>

          <Field label="IP назначения" htmlFor="destination_ip" error={errors.destination_ip} required>
            {input('destination_ip', { placeholder: 'IPv4 или IPv6' })}
          </Field>

          <Field label="Порт назначения" htmlFor="destination_port" error={errors.destination_port}
                 hint="Например 443 или 443/tcp">
            {input('destination_port', { inputMode: 'numeric', maxLength: 12, placeholder: '0–65535' })}
          </Field>

          <AttackTypeField label="Тип атаки" value={form.attack_type} error={errors.attack_type}
                           onChange={(value) => set('attack_type', value)} onPrefill={applyPrefill} />

          <Field label="Средство обнаружения" htmlFor="detection_tool" error={errors.detection_tool} required>
            <select id="detection_tool" className="input" value={form.detection_tool}
                    onChange={(e) => set('detection_tool', e.target.value)}>
              <option value="">— выбрать —</option>
              {meta.detection_tools.map((t) => (
                <option key={t.value} value={t.value}>{t.label}</option>
              ))}
            </select>
          </Field>

          <Field label="Критичность" htmlFor="severity" error={errors.severity}>
            <select id="severity" className="input" value={form.severity}
                    onChange={(e) => set('severity', e.target.value)}>
              {meta.risk_levels.map((level) => (
                <option key={level} value={level}>{level}</option>
              ))}
            </select>
          </Field>

          <Field label="Название" htmlFor="title" error={errors.title}
                 hint="Пусто — «Тип атаки: источник → назначение»">
            {input('title', { maxLength: 255 })}
          </Field>

          <Field label="Теги" htmlFor="tags" error={errors.tags} hint="Enter или запятая — добавить тег">
            <TagInput id="tags" value={tags} onChange={setTags} />
          </Field>

          <AttributeRows rows={rows} onChange={setRows}
                         hint="Пустые строки не сохраняются. Ключевые поля станут атрибутами автоматически." />

          <div className="span-2 center">
            <button type="submit" className="btn btn-primary btn-wide" disabled={saving}>
              {saving ? 'Сохранение…' : 'Создать инцидент'}
            </button>
          </div>
        </form>
      </div>

      <aside className="aside-stack">
        {abuseCheck && (
          <AbuseIpPanel
            request={abuseCheck}
            currentCountry={attributeValue(rows, 'country')}
            // страна из AbuseIPDB — атрибутом «Страна» (в инциденте нет отдельного поля страны)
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
        <SimilarIncidentsPanel ip={form.source_ip} />
      </aside>
    </div>
  );
}
