'use client';

import { useState } from 'react';
import { ApiError, apiSend } from '@/lib/api';
import type { DatabaseGovSendResult } from '@/lib/types';
import { useApp } from './AppProvider';
import Field from './Field';

type Form = {
  cve: string;
  product: string;
  cvss: string;
  exploitation: string;
  description: string;
  response_measures: string;
};

/**
 * Новая запись threat-list в «Единой базе киберугроз»: CVE, продукт, CVSS, эксплуатация, описание и меры.
 * Отправляется отдельной кнопкой (автоотправка отчёта создаёт записи только с CVE и комментарием).
 * Запись своей организации с той же парой CVE + продукт сервис обновляет.
 */
export default function ThreatListCard({ cves, comment }: { cves: string[]; comment: string }) {
  const { notify } = useApp();
  const initial = (): Form => ({
    cve: cves[0] ?? '',
    product: '',
    cvss: '',
    exploitation: '',
    description: comment,
    response_measures: comment,
  });
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState<Form>(initial);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [sending, setSending] = useState(false);

  const set = (field: keyof Form, value: string) => setForm((prev) => ({ ...prev, [field]: value }));

  function start() {
    setForm(initial());
    setErrors({});
    setOpen(true);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const missing: Record<string, string> = {};
    if (!form.description.trim()) missing.description = 'Обязательное поле';
    if (!form.response_measures.trim()) missing.response_measures = 'Обязательное поле';
    setErrors(missing);
    if (Object.keys(missing).length) return;

    setSending(true);
    try {
      const result = await apiSend<DatabaseGovSendResult>('POST', '/database-gov/threat-list', {
        ...form,
        cvss: form.cvss.trim() === '' ? null : form.cvss.replace(',', '.'),
      });
      notify(result.notices);
      if (result.notices.every((n) => n.level === 'success')) setOpen(false);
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

  return (
    <div className="card">
      <div className="card-header row-between">
        <span>База CVE: новая запись</span>
        {!open && (
          <button type="button" className="btn btn-outline btn-sm" onClick={start}
                  title="Запись threat-list с продуктом, CVSS и эксплуатацией">
            + Запись threat-list
          </button>
        )}
      </div>
      {open && (
        <form className="card-body form-grid" onSubmit={submit} noValidate>
          <Field label="CVE" htmlFor="tl-cve" error={errors.cve} hint="Например, CVE-2021-41773">
            <input id="tl-cve" className="input" list="tl-cve-options" value={form.cve}
                   onChange={(e) => set('cve', e.target.value)} />
            <datalist id="tl-cve-options">
              {cves.map((cve) => <option key={cve} value={cve} />)}
            </datalist>
          </Field>
          <Field label="Продукт" htmlFor="tl-product" error={errors.product}
                 hint="Запись с той же парой CVE + продукт обновится">
            <input id="tl-product" className="input" maxLength={255} value={form.product}
                   placeholder="Apache HTTP Server 2.4.49" onChange={(e) => set('product', e.target.value)} />
          </Field>
          <Field label="CVSS" htmlFor="tl-cvss" error={errors.cvss} hint="От 0 до 10, один знак после запятой">
            <input id="tl-cvss" className="input" type="number" min={0} max={10} step={0.1} value={form.cvss}
                   onChange={(e) => set('cvss', e.target.value)} />
          </Field>
          <Field label="Эксплуатация" htmlFor="tl-exploitation" error={errors.exploitation}>
            <input id="tl-exploitation" className="input" value={form.exploitation}
                   placeholder="Активно эксплуатируется, есть PoC…"
                   onChange={(e) => set('exploitation', e.target.value)} />
          </Field>
          <Field label="Описание атаки" htmlFor="tl-description" error={errors.description} wide required>
            <textarea id="tl-description" className="input" rows={4} value={form.description}
                      onChange={(e) => set('description', e.target.value)} />
          </Field>
          <Field label="Что сделать" htmlFor="tl-response" error={errors.response_measures} wide required>
            <textarea id="tl-response" className="input" rows={4} value={form.response_measures}
                      onChange={(e) => set('response_measures', e.target.value)} />
          </Field>
          <div className="actions span-2">
            <button type="submit" className="btn btn-primary" disabled={sending}>
              {sending ? 'Отправка…' : 'Отправить в базу CVE'}
            </button>
            <button type="button" className="btn btn-outline" disabled={sending} onClick={() => setOpen(false)}>
              Отмена
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
