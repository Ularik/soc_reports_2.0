'use client';

import { useEffect, useState } from 'react';
import { ApiError, apiGet, apiSend } from '@/lib/api';
import type { AttributeType, Organization } from '@/lib/types';
import { useApp } from '@/components/AppProvider';

export default function DirectoriesPage() {
  const { user, notify } = useApp();
  const canEdit = Boolean(user?.is_staff || user?.is_superuser);

  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [newOrg, setNewOrg] = useState({ name_en: '', name_ru: '' });
  const [attributeTypes, setAttributeTypes] = useState<AttributeType[]>([]);
  const [savingCorrelation, setSavingCorrelation] = useState(false);

  const loadOrgs = () => apiGet<Organization[]>('/organizations').then(setOrganizations).catch(() => undefined);

  useEffect(() => {
    loadOrgs();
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
    </>
  );
}
