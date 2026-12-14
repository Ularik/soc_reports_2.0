'use client';

import { BarElement, CategoryScale, Chart as ChartJS, LinearScale, Tooltip } from 'chart.js';
import { Bar } from 'react-chartjs-2';
import { percent } from '@/lib/format';

ChartJS.register(BarElement, CategoryScale, LinearScale, Tooltip);

// Одна серия (количество отчётов) — один цвет; категории подписаны на оси и в таблице под графиком.
const SERIES_COLOR = '#257de0';
const GRID_COLOR = '#e5e7eb';
const TEXT_SECONDARY = '#666666';

export default function BarChartCard({
  title,
  labels,
  data,
  total,
  loading,
}: {
  title: string;
  labels: string[];
  data: number[];
  total: number;
  loading?: boolean;
}) {
  const height = Math.max(120, labels.length * 30 + 40);

  return (
    <div className="card chart-card">
      <div className="card-header row-between">
        <span>{title}</span>
        <span className="muted small">всего: {total}</span>
      </div>
      <div className="card-body">
        {loading && <p className="muted">Загрузка…</p>}
        {!loading && !labels.length && <p className="muted">Нет данных за период</p>}
        {!loading && labels.length > 0 && (
          <>
            <div style={{ height }}>
              <Bar
                data={{
                  labels,
                  datasets: [
                    {
                      data,
                      backgroundColor: SERIES_COLOR,
                      hoverBackgroundColor: '#1f6bc2',
                      borderRadius: { topRight: 4, bottomRight: 4 },
                      borderSkipped: 'start',
                      barThickness: 16,
                    },
                  ],
                }}
                options={{
                  indexAxis: 'y',
                  responsive: true,
                  maintainAspectRatio: false,
                  animation: false,
                  plugins: {
                    legend: { display: false },
                    tooltip: {
                      callbacks: {
                        label: (ctx) => `${ctx.parsed.x ?? 0} отч. (${percent(ctx.parsed.x ?? 0, total)}%)`,
                      },
                    },
                  },
                  scales: {
                    x: {
                      beginAtZero: true,
                      grid: { color: GRID_COLOR },
                      border: { display: false },
                      ticks: { color: TEXT_SECONDARY, precision: 0 },
                    },
                    y: {
                      grid: { display: false },
                      ticks: {
                        color: TEXT_SECONDARY,
                        callback(value) {
                          const label = this.getLabelForValue(Number(value));
                          return label.length > 28 ? `${label.slice(0, 27)}…` : label;
                        },
                      },
                    },
                  },
                }}
              />
            </div>
            <table className="table table-compact">
              <thead>
                <tr>
                  <th>Значение</th>
                  <th className="num">Кол-во</th>
                  <th className="num">%</th>
                </tr>
              </thead>
              <tbody>
                {labels.map((label, i) => (
                  <tr key={`${label}-${i}`}>
                    <td>{label}</td>
                    <td className="num">{data[i]}</td>
                    <td className="num">{percent(data[i], total)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </div>
    </div>
  );
}
