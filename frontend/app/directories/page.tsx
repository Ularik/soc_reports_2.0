'use client';

import { useEffect, useState } from 'react';
import { ApiError, apiGet, apiSend } from '@/lib/api';
import type { AttributeType, Organization, Pattern } from '@/lib/types';
import { useApp } from '@/components/AppProvider';
import Field from '@/components/Field';

const EMPTY_PATTERN = {
  name: '',
  country: '',
  attack_type: '',
  description: '',
  methods: '',
  detection_tool: '',
  protocols_ports: '',
  risk_assessment: 'Низкая',
  potential_impact: '',
  data_or_payload: '',
  response_actions: '',
};
type PatternForm = typeof EMPTY_PATTERN;

function toForm(p: Pattern): PatternForm {
  const form = { ...EMPTY_PATTERN };
  for (const key of Object.keys(form) as (keyof PatternForm)[]) form[key] = (p[key] as string | null) ?? '';
  return form;
}

export default function DirectoriesPage() {
  const { user, notify } = useApp();
  const canEdit = Boolean(user?.is_staff || user?.is_superuser);

  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [newOrg, setNewOrg] = useState({ name_en: '', name_ru: '' });
  const [patterns, setPatterns] = useState<Pattern[]>([]);
  const [editing, setEditing] = useState<number | 'new' | null>(null);
  const [patternForm, setPatternForm] = useState<PatternForm>(EMPTY_PATTERN);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [attributeTypes, setAttributeTypes] = useState<AttributeType[]>([]);
  const [savingCorrelation, setSavingCorrelation] = useState(false);
  const { meta } = useApp();

  const loadOrgs = () => apiGet<Organization[]>('/organizations').then(setOrganizations).catch(() => undefined);
  const loadPatterns = () => apiGet<Pattern[]>('/patterns').then(setPatterns).catch(() => undefined);

  useEffect(() => {
    loadOrgs();
    loadPatterns();
    apiGet<AttributeType[]>('/attribute-types').then(setAttributeTypes).catch(() => undefined);
  }, []);

  async function toggleCorrelation(type: AttributeType) {
    setSavingCorrelation(true);
    try {
      const saved = await apiSend<AttributeType[]>('PUT', '/attribute-types', {
        correlate_default: { [type.name]: !type.correlate_default },
      });
      setAttributeTypes(saved);
      notify({
        level: 'success',
        text: `«${type.label}»: новые атрибуты ${type.correlate_default ? 'не будут' : 'будут'} коррелировать`,
      });
    } catch (err) {
      fail(err);
    } finally {
      setSavingCorrelation(false);
    }
  }

  function fail(err: unknown) {
    notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Ошибка запроса' });
    if (err instanceof ApiError) setErrors(err.fieldErrors);
  }

  async function addOrg(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiSend('POST', '/organizations', newOrg);
      setNewOrg({ name_en: '', name_ru: '' });
      notify({ level: 'success', text: 'Организация добавлена' });
      loadOrgs();
    } catch (err) {
      fail(err);
    }
  }

  async function removeOrg(org: Organization) {
    if (!window.confirm(`Удалить организацию «${org.name_ru}»? В отчётах она станет пустой.`)) return;
    try {
      await apiSend('DELETE', `/organizations/${org.id}`);
      loadOrgs();
    } catch (err) {
      fail(err);
    }
  }

  function startEdit(target: Pattern | 'new') {
    setErrors({});
    setEditing(target === 'new' ? 'new' : target.id);
    setPatternForm(target === 'new' ? EMPTY_PATTERN : toForm(target));
  }

  async function savePattern(e: React.FormEvent) {
    e.preventDefault();
    try {
      if (editing === 'new') await apiSend('POST', '/patterns', patternForm);
      else await apiSend('PUT', `/patterns/${editing}`, patternForm);
      notify({ level: 'success', text: 'Шаблон сохранён' });
      setEditing(null);
      loadPatterns();
    } catch (err) {
      fail(err);
    }
  }

  async function removePattern(p: Pattern) {
    if (!window.confirm(`Удалить шаблон «${p.name}»?`)) return;
    try {
      await apiSend('DELETE', `/patterns/${p.id}`);
      loadPatterns();
    } catch (err) {
      fail(err);
    }
  }

  const setP = (key: keyof PatternForm, value: string) => setPatternForm((f) => ({ ...f, [key]: value }));
  const pInput = (key: keyof PatternForm, label: string, wide = false, multiline = false) => (
    <Field label={label} htmlFor={`p-${key}`} error={errors[key]} wide={wide}>
      {multiline ? (
        <textarea id={`p-${key}`} className="input" rows={2} value={patternForm[key]}
                  onChange={(e) => setP(key, e.target.value)} />
      ) : (
        <input id={`p-${key}`} className="input" value={patternForm[key]} onChange={(e) => setP(key, e.target.value)} />
      )}
    </Field>
  );

  const patternEditor = (
    <form className="form-grid editor" onSubmit={savePattern}>
      {pInput('name', 'Название шаблона')}
      {pInput('attack_type', 'Тип угрозы')}
      {pInput('country', 'Страна')}
      <Field label="Средство обнаружения" htmlFor="p-detection_tool" error={errors.detection_tool}>
        <select id="p-detection_tool" className="input" value={patternForm.detection_tool}
                onChange={(e) => setP('detection_tool', e.target.value)}>
          <option value="">—</option>
          {meta.detection_tools.map((t) => (
            <option key={t.value} value={t.value}>{t.label}</option>
          ))}
        </select>
      </Field>
      {pInput('methods', 'Методы атаки')}
      {pInput('protocols_ports', 'Протоколы и порты')}
      <Field label="Критичность" htmlFor="p-risk" error={errors.risk_assessment}>
        <select id="p-risk" className="input" value={patternForm.risk_assessment}
                onChange={(e) => setP('risk_assessment', e.target.value)}>
          {meta.risk_levels.map((level) => (
            <option key={level} value={level}>{level}</option>
          ))}
        </select>
      </Field>
      <div className="field" />
      {pInput('description', 'Описание атаки', true, true)}
      {pInput('potential_impact', 'Потенциальные последствия', true, true)}
      {pInput('data_or_payload', 'Data / payload', true, true)}
      {pInput('response_actions', 'Реагирование на инцидент', true, true)}
      <div className="span-2 actions">
        <button type="submit" className="btn btn-primary">Сохранить</button>
        <button type="button" className="btn btn-outline" onClick={() => setEditing(null)}>Отмена</button>
      </div>
    </form>
  );

  return (
    <>
      <h1>Справочники</h1>
      {!canEdit && <div className="alert alert-info">Изменять справочники могут только сотрудники с правами staff.</div>}

      <section className="card">
        <div className="card-header">Организации</div>
        <div className="card-body">
          <table className="table table-compact">
            <thead>
              <tr>
                <th>Код (англ.)</th>
                <th>Название</th>
                {canEdit && <th />}
              </tr>
            </thead>
            <tbody>
              {organizations.map((o) => (
                <tr key={o.id}>
                  <td className="mono">{o.name_en}</td>
                  <td>{o.name_ru}</td>
                  {canEdit && (
                    <td className="num">
                      <button className="btn btn-danger-link" onClick={() => removeOrg(o)}>Удалить</button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          {canEdit && (
            <form className="filters" onSubmit={addOrg}>
              <input className="input" placeholder="Код: FIN, GTS, GNS, GP, MID, ADM…" required value={newOrg.name_en}
                     onChange={(e) => setNewOrg({ ...newOrg, name_en: e.target.value })} />
              <input className="input" placeholder="Название" required value={newOrg.name_ru}
                     onChange={(e) => setNewOrg({ ...newOrg, name_ru: e.target.value })} />
              <button type="submit" className="btn btn-primary">Добавить</button>
            </form>
          )}
          <p className="hint">Коды FIN, GTS, GNS, GP, MID, ADM используются в статистической Excel-форме.</p>
        </div>
      </section>

      <section className="card" id="correlation">
        <div className="card-header">Корреляция атрибутов по умолчанию</div>
        <div className="card-body">
          <p className="hint" style={{ marginTop: 0 }}>
            Инциденты сравниваются с инцидентами всех организаций по значениям атрибутов. Галочка задаёт,
            будет ли коррелировать <strong>новый</strong> атрибут этого типа; у уже сохранённых атрибутов корреляция
            меняется в карточке инцидента. В MISP снятая галочка — «Disable correlation».
          </p>
          <div className="checkbox-grid">
            {attributeTypes.map((t) => (
              <label key={t.name} className="checkbox">
                <input type="checkbox" checked={t.correlate_default} disabled={!canEdit || savingCorrelation}
                       onChange={() => toggleCorrelation(t)} />
                <span>{t.label}</span>
                <span className="mono muted small">{t.misp_type}</span>
              </label>
            ))}
          </div>
        </div>
      </section>

      <section className="card">
        <div className="card-header row-between">
          <span>Шаблоны атак</span>
          {canEdit && editing === null && (
            <button className="btn btn-primary" onClick={() => startEdit('new')}>Новый шаблон</button>
          )}
        </div>
        <div className="card-body">
          {editing === 'new' && patternEditor}
          <table className="table table-compact">
            <thead>
              <tr>
                <th>Название</th>
                <th>Тип угрозы</th>
                <th>Средство</th>
                <th>Критичность</th>
                {canEdit && <th />}
              </tr>
            </thead>
            <tbody>
              {patterns.map((p) =>
                editing === p.id ? (
                  <tr key={p.id}>
                    <td colSpan={canEdit ? 5 : 4}>{patternEditor}</td>
                  </tr>
                ) : (
                  <tr key={p.id}>
                    <td>{p.name}</td>
                    <td>{p.attack_type ?? '—'}</td>
                    <td>{p.detection_tool ?? '—'}</td>
                    <td>{p.risk_assessment}</td>
                    {canEdit && (
                      <td className="num nowrap">
                        <button className="btn btn-link" onClick={() => startEdit(p)}>Изменить</button>
                        <button className="btn btn-danger-link" onClick={() => removePattern(p)}>Удалить</button>
                      </td>
                    )}
                  </tr>
                ),
              )}
              {!patterns.length && (
                <tr>
                  <td colSpan={5} className="center muted">Шаблонов нет — они создаются и из формы отчёта</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
