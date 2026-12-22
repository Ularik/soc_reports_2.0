'use client';

import { useEffect, useState } from 'react';
import { type ApiError, apiGet } from '@/lib/api';
import type { AttributeType } from '@/lib/types';

/** Строка формы: атрибут отчёта или инцидента (CVE, хост, страна, payload, URL, хэш…). */
export type AttributeRow = {
  key: number;
  type: string;
  value: string;
  comment: string;
  error?: string;
  // что подставила подстановка по типу угрозы — пока строка не изменена, следующая подстановка её заменит
  prefilled?: { type: string; value: string };
};

// многострочные значения — textarea
const MULTILINE_TYPES = new Set(['payload', 'data', 'comment']);

let rowKey = 0;
export const newAttributeRow = (type = '', value = ''): AttributeRow => ({ key: ++rowKey, type, value, comment: '' });

/** Заполненные строки — только они уходят на сервер. */
export const filledAttributeRows = (rows: AttributeRow[]) => rows.filter((r) => r.type && r.value.trim());

/** Тело запроса из заполненных строк. */
export const attributesPayload = (filled: AttributeRow[]) =>
  filled.map(({ type, value, comment }) => ({ type, value, comment }));

/** Первое значение атрибута этого типа (например страна — для сравнения с AbuseIPDB). */
export const attributeValue = (rows: AttributeRow[], type: string) =>
  rows.find((r) => r.type === type && r.value.trim())?.value ?? '';

/** Ставит значение в первую пустую строку этого типа или добавляет новую строку. */
export function withAttributeValue(rows: AttributeRow[], type: string, value: string): AttributeRow[] {
  const empty = rows.find((r) => r.type === type && !r.value.trim());
  if (empty) return rows.map((r) => (r.key === empty.key ? { ...r, value } : r));
  return [...rows, newAttributeRow(type, value)];
}

/**
 * Добавляет атрибуты (например из предыдущего отчёта): заполненные строки сохраняются, повторы не добавляются,
 * пустые строки тех же типов заполняются.
 */
export function withAttributes(
  rows: AttributeRow[],
  attributes: { type: string; value: string; comment: string }[],
): AttributeRow[] {
  let result = rows;
  for (const a of attributes) {
    const same = (r: AttributeRow) => r.type === a.type && r.value.trim().toLowerCase() === a.value.trim().toLowerCase();
    if (result.some(same)) continue;
    const empty = result.find((r) => r.type === a.type && !r.value.trim());
    result = empty
      ? result.map((r) => (r.key === empty.key ? { ...r, value: a.value, comment: a.comment } : r))
      : [...result, { ...newAttributeRow(a.type, a.value), comment: a.comment }];
  }
  return result;
}

/**
 * Атрибуты подстановки по типу угрозы (данные прошлого отчёта/инцидента). Строки прошлой подстановки,
 * которые пользователь не менял, заменяются, а не копятся рядом с новыми (иначе при повторном выборе типа
 * получались две Data, два комментария…). Изменённые и введённые вручную строки сохраняются.
 */
export function withPrefillAttributes(
  rows: AttributeRow[],
  attributes: { type: string; value: string; comment: string }[],
): AttributeRow[] {
  const untouched = (r: AttributeRow) => r.prefilled && r.type === r.prefilled.type && r.value === r.prefilled.value;
  const cleared = rows.map((r) => (untouched(r) ? { ...r, value: '', comment: '', prefilled: undefined } : r));
  const merged = withAttributes(cleared, attributes);
  const before = new Map(cleared.map((r) => [r.key, r.value]));
  // строки, заполненные сейчас, помечаем; лишние пустые строки, оставшиеся от прошлой подстановки, убираем
  const marked = merged.map((r) => (r.value && before.get(r.key) !== r.value
    ? { ...r, prefilled: { type: r.type, value: r.value } } : r));
  const wasPrefilled = new Set(rows.filter(untouched).map((r) => r.key));
  return marked.filter((r, i) => !(wasPrefilled.has(r.key) && !r.value.trim()
    && marked.some((o, j) => j !== i && o.type === r.type && (o.value.trim() || j < i))));
}

/**
 * Результат проверки AbuseIPDB атрибутами (добавляются автоматически после «Проверить»): прежние атрибуты этих типов из проверки (комментарий начинается
 * с «AbuseIPDB») заменяются, страна ставится, только если её ещё нет (иначе — кнопка «Подставить страну»).
 */
export function withAbuseAttributes(
  rows: AttributeRow[],
  attributes: { type: string; value: string; comment: string }[],
): AttributeRow[] {
  const replaced = new Set(attributes.map((a) => a.type).filter((t) => t !== 'country'));
  const kept = rows.filter((r) => !(replaced.has(r.type) && r.comment.startsWith('AbuseIPDB')));
  const hasCountry = Boolean(attributeValue(kept, 'country'));
  return withAttributes(kept, attributes.filter((a) => a.type !== 'country' || !hasCountry));
}

/**
 * Ошибки значений атрибутов из ответа 422 (loc = ['body', 'attributes', индекс, 'value']) — у своих строк.
 * Возвращает строки с ошибками; из fieldErrors убирается общее поле value.
 */
export function withAttributeErrors(
  rows: AttributeRow[],
  filled: AttributeRow[],
  err: ApiError,
  fieldErrors: Record<string, string>,
): AttributeRow[] {
  const rowErrors = new Map<number, string>();
  for (const { loc, message } of err.validation) {
    if (loc[1] === 'attributes' && typeof loc[2] === 'number') {
      rowErrors.set(filled[loc[2]]?.key, message);
      delete fieldErrors.value;
    }
  }
  return rows.map((r) => ({ ...r, error: rowErrors.get(r.key) }));
}

/** Редактор атрибутов: тип, значение, комментарий; пустые строки не сохраняются. */
export default function AttributeRows({
  rows,
  onChange,
  hint,
}: {
  rows: AttributeRow[];
  onChange: (update: (rows: AttributeRow[]) => AttributeRow[]) => void;
  hint?: string;
}) {
  const [types, setTypes] = useState<AttributeType[]>([]);

  useEffect(() => {
    apiGet<AttributeType[]>('/attribute-types').then(setTypes).catch(() => undefined);
  }, []);

  const setRow = (key: number, changes: Partial<AttributeRow>) =>
    onChange((list) => list.map((r) => (r.key === key ? { ...r, ...changes, error: undefined } : r)));

  return (
    <div className="field span-2">
      <span className="field-label">Атрибуты</span>
      <div className="attribute-rows">
        {rows.map((r) => (
          <div key={r.key} className="attribute-row">
            <select className="input" value={r.type} aria-label="Тип атрибута"
                    onChange={(e) => setRow(r.key, { type: e.target.value })}>
              <option value="">— тип —</option>
              {types.map((t) => (
                <option key={t.name} value={t.name}>{t.label}</option>
              ))}
            </select>
            <div>
              {MULTILINE_TYPES.has(r.type) ? (
                <textarea className="input mono" rows={2} placeholder="Значение" value={r.value} aria-label="Значение"
                          onChange={(e) => setRow(r.key, { value: e.target.value })} />
              ) : (
                <input className="input mono" placeholder="Значение" value={r.value} aria-label="Значение"
                       onChange={(e) => setRow(r.key, { value: e.target.value })} />
              )}
              {r.error && <div className="field-error">{r.error}</div>}
            </div>
            <input className="input" placeholder="Комментарий" value={r.comment} maxLength={1000}
                   aria-label="Комментарий" onChange={(e) => setRow(r.key, { comment: e.target.value })} />
            <button type="button" className="btn btn-danger-link" title="Убрать строку"
                    onClick={() => onChange((list) => list.filter((x) => x.key !== r.key))}>×</button>
          </div>
        ))}
      </div>
      <div>
        <button type="button" className="btn btn-outline btn-sm"
                onClick={() => onChange((list) => [...list, newAttributeRow()])}>
          + Атрибут
        </button>
      </div>
      <div className="hint">{hint ?? 'Пустые строки не сохраняются.'}</div>
    </div>
  );
}
