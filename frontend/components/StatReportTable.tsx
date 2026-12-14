'use client';

import type { RiskLevel, StatUser } from '@/lib/types';

// Порядок ведомств — как в Excel-форме; коды — Organization.name_en (см. backend services/stat_report.py)
const ORGS = [
  { code: 'FIN', label: 'МФ' },
  { code: 'GTS', label: 'ГТС' },
  { code: 'GNS', label: 'ГНС' },
  { code: 'GP', label: 'ГП "Инфоком"' },
  { code: 'MID', label: 'МИД' },
  { code: 'ADM', label: 'УДП КР' },
];
const HIGH: RiskLevel[] = ['Критическая', 'Высокая'];
const LOW: RiskLevel[] = ['Средняя', 'Низкая'];
// Столбцы без данных в системе (как в Excel): Лож., СФ Н/М, ФОМС Н/М, ДЗ, Рапорты, Официальные письма, Иные
const EXTRA_COLUMNS = 9;
const COLUMNS = 3 + ORGS.length * 2 + EXTRA_COLUMNS + 1;

const sum = (risks: Partial<Record<RiskLevel, number>> | undefined, levels: RiskLevel[]) =>
  levels.reduce((acc, level) => acc + (risks?.[level] ?? 0), 0);

export default function StatReportTable({ users, message }: { users: StatUser[]; message?: string }) {
  const totals = ORGS.map(() => [0, 0]);
  let grandTotal = 0;

  const rows = users.map((user, index) => {
    const cells = ORGS.map((org, i) => {
      const risks = user.organizations[org.code];
      const high = sum(risks, HIGH);
      const low = sum(risks, LOW);
      totals[i][0] += high;
      totals[i][1] += low;
      return [high, low];
    });
    // все отчёты сотрудника, включая организации вне столбцов таблицы
    const userTotal = Object.values(user.organizations).reduce(
      (acc, risks) => acc + Object.values(risks).reduce((a, b) => a + (b ?? 0), 0),
      0,
    );
    grandTotal += userTotal;
    return (
      <tr key={user.username ?? `none-${index}`}>
        <td>{index + 1}</td>
        <td className="left">{user.display_name ?? '— (без пользователя)'}</td>
        <td />
        {cells.flatMap(([high, low], i) => [<td key={`h${i}`}>{high}</td>, <td key={`l${i}`}>{low}</td>])}
        {Array.from({ length: EXTRA_COLUMNS }, (_, i) => (
          <td key={`e${i}`}>0</td>
        ))}
        <td className="strong">{userTotal}</td>
      </tr>
    );
  });

  return (
    <div className="table-wrap">
      <table className="table report-table">
        <thead>
          <tr>
            <th rowSpan={3}>№</th>
            <th rowSpan={3}>ФИО</th>
            <th rowSpan={3}>Проанализированные правила</th>
            <th colSpan={13}>SOC</th>
            <th colSpan={4}>IRP</th>
            <th rowSpan={3}>ДЗ</th>
            <th rowSpan={3}>Рапорты</th>
            <th rowSpan={3}>Официальные письма</th>
            <th rowSpan={3}>Иные мероприятия</th>
            <th rowSpan={3}>Всего отчетов</th>
          </tr>
          <tr>
            {ORGS.map((org) => (
              <th key={org.code} colSpan={2}>
                {org.label}
              </th>
            ))}
            <th rowSpan={2}>Лож.</th>
            <th colSpan={2}>СФ</th>
            <th colSpan={2}>ФОМС</th>
          </tr>
          <tr>
            {Array.from({ length: ORGS.length + 2 }, (_, i) => [
              <th key={`h${i}`} className="italic-red">Н</th>,
              <th key={`m${i}`} className="italic-red">М</th>,
            ])}
          </tr>
        </thead>
        <tbody>
          {message || !users.length ? (
            <tr>
              <td colSpan={COLUMNS} className="center muted">
                {message ?? 'За выбранный период отчетов нет'}
              </td>
            </tr>
          ) : (
            rows
          )}
        </tbody>
        {!message && users.length > 0 && (
          <tfoot>
            <tr className="strong">
              <td colSpan={3}>Итого</td>
              {totals.flatMap(([high, low], i) => [<td key={`h${i}`}>{high}</td>, <td key={`l${i}`}>{low}</td>])}
              {Array.from({ length: EXTRA_COLUMNS }, (_, i) => (
                <td key={`e${i}`}>0</td>
              ))}
              <td>{grandTotal}</td>
            </tr>
          </tfoot>
        )}
      </table>
    </div>
  );
}
