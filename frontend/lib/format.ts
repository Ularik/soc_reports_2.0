// Даты показываются в часовом поясе сервера (TIME_ZONE бэкенда, приходит в /api/meta),
// в нём же сервер понимает введённое время выявления угрозы.

function parts(date: Date, timeZone: string) {
  const fmt = new Intl.DateTimeFormat('en-CA', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
  const map: Record<string, string> = {};
  for (const p of fmt.formatToParts(date)) map[p.type] = p.value;
  return map;
}

/** '2026/12/11 08:44:25' */
export function formatDateTime(value: string | Date, timeZone: string): string {
  const p = parts(new Date(value), timeZone);
  return `${p.year}/${p.month}/${p.day} ${p.hour}:${p.minute}:${p.second}`;
}

/** 'YYYY-MM-DD' сегодняшней даты в поясе сервера */
export function todayIso(timeZone: string): string {
  const p = parts(new Date(), timeZone);
  return `${p.year}-${p.month}-${p.day}`;
}

/** Первый день текущего месяца, 'YYYY-MM-DD' */
export function monthStartIso(timeZone: string): string {
  return `${todayIso(timeZone).slice(0, 8)}01`;
}

const regionNames =
  typeof Intl !== 'undefined' && 'DisplayNames' in Intl
    ? new Intl.DisplayNames(['ru'], { type: 'region' })
    : null;

/** Код страны -> название ('RU' -> 'Россия'); не код — как есть. */
export function countryName(code: string | null | undefined): string {
  if (!code) return 'не указана';
  if (code === 'Прочие') return code;
  const upper = code.trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(upper)) {
    try {
      return regionNames?.of(upper) ?? upper;
    } catch {
      return upper;
    }
  }
  return code;
}

export function percent(value: number, total: number): number {
  return total ? Math.round((value / total) * 1000) / 10 : 0;
}

export const STATUS_BADGE: Record<string, string> = {
  new: 'badge badge-low',
  in_progress: 'badge badge-medium',
  resolved: 'badge badge-ok',
  false_positive: 'badge badge-muted',
};

/** '10.0.0.1:443', '[2001:db8::1]:443' или просто IP без порта */
export function ipPort(ip: string, port: number | null | undefined): string {
  if (port === null || port === undefined) return ip;
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

export const RISK_BADGE: Record<string, string> = {
  'Критическая': 'badge badge-critical',
  'Высокая': 'badge badge-high',
  'Средняя': 'badge badge-medium',
  'Низкая': 'badge badge-low',
};
