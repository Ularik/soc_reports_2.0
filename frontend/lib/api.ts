// Клиент API. Все запросы идут на /api/* того же origin (прокси Next.js -> FastAPI),
// JWT лежит в httpOnly cookie и отправляется браузером сам.

export const FIELD_LABELS: Record<string, string> = {
  detection_date: 'Дата и время выявления угрозы',
  country: 'Страна',
  organization_id: 'Организация',
  pattern_id: 'Шаблон',
  pattern_name: 'Шаблон',
  attack_type: 'Тип угрозы',
  source_ip: 'Источник угрозы',
  destination_ip: 'Адрес назначения',
  destination_port: 'Порт назначения',
  incident_id: 'Инцидент',
  attributes: 'Атрибуты',
  value: 'Значение атрибута',
  tags: 'Теги',
  title: 'Название',
  status: 'Статус',
  severity: 'Критичность',
  fields: 'Поля корреляции',
  detection_tool: 'Средство обнаружения',
  cve: 'CVE',
  host: 'Host',
  short_description: 'Краткое описание',
  methods: 'Методы атаки',
  protocols_ports: 'Протоколы и порты',
  potential_impact: 'Потенциальные последствия',
  risk_assessment: 'Критичность',
  data_or_payload: 'Data / payload',
  payload: 'Payload',
  response_actions: 'Реагирование на инцидент',
  name: 'Название',
  name_en: 'Название (англ.)',
  name_ru: 'Название',
  description: 'Описание',
  username: 'Логин',
  password: 'Пароль',
};

export interface ValidationItem {
  loc: (string | number)[];
  msg: string;
  type?: string;
}

export class ApiError extends Error {
  status: number;
  /** ошибки по полям из ответа 422: {поле: сообщение} */
  fieldErrors: Record<string, string>;
  /** ошибки 422 целиком: loc с индексами элементов списков (['body', 'attributes', 1, 'value']) */
  validation: { loc: (string | number)[]; message: string }[];

  constructor(status: number, message: string, fieldErrors: Record<string, string> = {},
              validation: { loc: (string | number)[]; message: string }[] = []) {
    super(message);
    this.status = status;
    this.fieldErrors = fieldErrors;
    this.validation = validation;
  }
}

function translateMessage(item: ValidationItem): string {
  const msg = item.msg.replace(/^Value error, /, '');
  switch (item.type) {
    case 'missing':
      return 'Обязательное поле.';
    case 'string_too_short':
      return 'Обязательное поле.';
    case 'string_too_long':
      return 'Слишком длинное значение.';
    case 'literal_error':
    case 'enum':
      return 'Выберите значение из списка.';
    case 'int_parsing':
    case 'int_type':
      return 'Некорректное значение.';
    default:
      return msg;
  }
}

async function parseError(res: Response): Promise<ApiError> {
  let detail: unknown = res.statusText;
  try {
    detail = (await res.json()).detail;
  } catch {
    /* тело не JSON */
  }
  if (Array.isArray(detail)) {
    const fieldErrors: Record<string, string> = {};
    for (const item of detail as ValidationItem[]) {
      // ошибка элемента списка (['body', 'tags', 0]) относится к самому полю
      const named = item.loc.filter((part) => typeof part === 'string');
      const field = String(named[named.length - 1] ?? item.loc[item.loc.length - 1]);
      fieldErrors[field] ??= translateMessage(item);
    }
    const names = Object.keys(fieldErrors).map((f) => FIELD_LABELS[f] ?? f);
    const validation = (detail as ValidationItem[]).map((item) => ({ loc: item.loc, message: translateMessage(item) }));
    return new ApiError(res.status, `Проверьте поля: ${names.join(', ')}`, fieldErrors, validation);
  }
  return new ApiError(res.status, typeof detail === 'string' ? detail : `Ошибка ${res.status}`);
}

function redirectToLogin() {
  const next = window.location.pathname + window.location.search;
  window.location.href = `/login?next=${encodeURIComponent(next)}`;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');

  const res = await fetch(`/api${path}`, { ...init, headers, credentials: 'same-origin' });

  if (res.status === 401 && !path.startsWith('/auth/login')) {
    redirectToLogin();
    throw new ApiError(401, 'Требуется вход в систему');
  }
  if (!res.ok) throw await parseError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const apiGet = <T>(path: string, signal?: AbortSignal) => api<T>(path, { signal });

export const apiSend = <T>(method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string, body?: unknown) =>
  api<T>(path, { method, body: body === undefined ? undefined : JSON.stringify(body) });

/** query-строка без пустых значений */
export function qs(params: Record<string, string | number | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== null && value !== undefined && value !== '') search.set(key, String(value));
  }
  const str = search.toString();
  return str ? `?${str}` : '';
}

/** Скачивание файла по ссылке API (cookie уходит автоматически). */
export function downloadFile(path: string) {
  const link = document.createElement('a');
  link.href = `/api${path}`;
  link.download = '';
  document.body.appendChild(link);
  link.click();
  link.remove();
}
