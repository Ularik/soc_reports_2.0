'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, apiGet, downloadFile, qs } from '@/lib/api';
import { countryName, todayIso } from '@/lib/format';
import type { ChartData, IpCounts, Organization, StatUser } from '@/lib/types';
import { useApp } from '@/components/AppProvider';
import BarChartCard from '@/components/BarChartCard';
import StatReportTable from '@/components/StatReportTable';

interface Filter {
  department: string;
  start: string;
  end: string;
}

interface Charts {
  attacks: ChartData;
  risks: ChartData;
  countries: ChartData;
  ips: IpCounts;
}

export default function AnalyticsPage() {
  const { meta, notify } = useApp();
  const today = todayIso(meta.time_zone);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [filter, setFilter] = useState<Filter>({ department: '', start: today, end: today });
  const [charts, setCharts] = useState<Charts | null>(null);
  const [chartsLoading, setChartsLoading] = useState(true);
  const chartsRequest = useRef(0);

  const [statPeriod, setStatPeriod] = useState({ start: today, end: today });
  const [statUsers, setStatUsers] = useState<StatUser[]>([]);
  const [statMessage, setStatMessage] = useState<string | undefined>('Загрузка…');

  // часовой пояс сервера приходит асинхронно — пересчитываем «сегодня»
  useEffect(() => {
    setFilter((f) => ({ ...f, start: today, end: today }));
    setStatPeriod({ start: today, end: today });
  }, [today]);

  useEffect(() => {
    apiGet<Organization[]>('/organizations').then(setOrganizations).catch(() => undefined);
  }, []);

  const loadCharts = useCallback(
    async (f: Filter) => {
      const requestId = ++chartsRequest.current;
      setChartsLoading(true);
      const query = qs({ department: f.department, start: f.start, end: f.end });
      try {
        const [attacks, risks, countries, ips] = await Promise.all([
          apiGet<ChartData>(`/analytics/attack-types${query}`),
          apiGet<ChartData>(`/analytics/risk-assessments${query}`),
          apiGet<ChartData>(`/analytics/countries${query}`),
          apiGet<IpCounts>(`/analytics/ip-counts${query}`),
        ]);
        if (requestId !== chartsRequest.current) return; // пришёл ответ на устаревший запрос
        // критичность — в фиксированном порядке уровней, а не по количеству
        const order = meta.risk_levels as (string | null)[];
        const riskPairs = risks.labels
          .map((label, i) => [label, risks.data[i]] as const)
          .sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0]));
        setCharts({
          attacks,
          countries,
          ips,
          risks: { ...risks, labels: riskPairs.map((p) => p[0]), data: riskPairs.map((p) => p[1]) },
        });
      } catch (err) {
        notify({ level: 'error', text: err instanceof ApiError ? err.message : 'Не удалось загрузить аналитику' });
      } finally {
        if (requestId === chartsRequest.current) setChartsLoading(false);
      }
    },
    [meta.risk_levels, notify],
  );

  const loadStats = useCallback(async (period: { start: string; end: string }) => {
    setStatMessage('Загрузка…');
    try {
      const data = await apiGet<{ users: StatUser[] }>(`/analytics/stat-report${qs(period)}`);
      setStatUsers(data.users);
      setStatMessage(undefined);
    } catch {
      setStatMessage('Не удалось загрузить данные');
    }
  }, []);

  useEffect(() => {
    loadCharts({ department: '', start: today, end: today });
    loadStats({ start: today, end: today });
  }, [today, loadCharts, loadStats]);

  const label = (value: string | null) => value ?? 'не указано';

  return (
    <>
      <section>
        <h1>Аналитика по атакам</h1>
        <form
          className="filters"
          onSubmit={(e) => {
            e.preventDefault();
            loadCharts(filter);
          }}
        >
          <label>
            Министерство:
            <select className="input" value={filter.department}
                    onChange={(e) => setFilter({ ...filter, department: e.target.value })}>
              <option value="">Все министерства</option>
              {organizations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name_en} {o.name_ru}
                </option>
              ))}
            </select>
          </label>
          <label>
            С:
            <input type="date" className="input" value={filter.start}
                   onChange={(e) => setFilter({ ...filter, start: e.target.value })} />
          </label>
          <label>
            По:
            <input type="date" className="input" value={filter.end}
                   onChange={(e) => setFilter({ ...filter, end: e.target.value })} />
          </label>
          <button type="submit" className="btn btn-primary">Показать</button>
        </form>

        <div className="charts-grid">
          <BarChartCard title="Типы атак (топ-10)" loading={chartsLoading}
                        labels={(charts?.attacks.labels ?? []).map(label)}
                        data={charts?.attacks.data ?? []} total={charts?.attacks.total ?? 0} />
          <BarChartCard title="Критичность" loading={chartsLoading}
                        labels={(charts?.risks.labels ?? []).map(label)}
                        data={charts?.risks.data ?? []} total={charts?.risks.total ?? 0} />
          <BarChartCard title="Страны (топ-10)" loading={chartsLoading}
                        labels={(charts?.countries.labels ?? []).map(countryName)}
                        data={charts?.countries.data ?? []} total={charts?.countries.total ?? 0} />
        </div>

        <div className="card">
          <div className="card-header row-between">
            <span>Source IP (топ-10)</span>
            <span className="muted small">уникальных IP: {charts?.ips.total ?? '—'}</span>
          </div>
          <div className="card-body">
            <table className="table table-compact">
              <thead>
                <tr>
                  <th>Source IP</th>
                  <th>Страна — количество</th>
                </tr>
              </thead>
              <tbody>
                {charts?.ips.items.map((row) => (
                  <tr key={row.ip}>
                    <td className="mono">{row.ip}</td>
                    <td>
                      {row.countries.map((c, i) => (
                        <div key={i}>
                          {countryName(c.country)} — {c.count}
                        </div>
                      ))}
                    </td>
                  </tr>
                ))}
                {charts && !charts.ips.items.length && (
                  <tr>
                    <td colSpan={2} className="center muted">Нет данных</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section>
        <h1>Статистический отчет по работе</h1>
        <form
          className="filters"
          onSubmit={(e) => {
            e.preventDefault();
            loadStats(statPeriod);
          }}
        >
          <label>
            С:
            <input type="date" className="input" value={statPeriod.start}
                   onChange={(e) => setStatPeriod({ ...statPeriod, start: e.target.value })} />
          </label>
          <label>
            По:
            <input type="date" className="input" value={statPeriod.end}
                   onChange={(e) => setStatPeriod({ ...statPeriod, end: e.target.value })} />
          </label>
          <button type="submit" className="btn btn-primary">Показать</button>
          <button type="button" className="btn btn-success"
                  onClick={() => downloadFile(`/analytics/stat-report/xlsx${qs(statPeriod)}`)}>
            Скачать Excel
          </button>
        </form>
        <StatReportTable users={statUsers} message={statMessage} />
      </section>
    </>
  );
}
