'use client';

import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { apiGet } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { ReportPrefill } from '@/lib/types';
import { useApp } from './AppProvider';
import Field from './Field';

const sameAttackType = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

/**
 * Тип угрозы (необязательный) с подсказками из прошлых отчётов и инцидентов. Тип из подсказок вызывает
 * onPrefill с данными последнего отчёта или инцидента с этим типом (GET /reports/prefill) — форма решает,
 * что из них подставить. Свой тип просто сохраняется. resetKey меняется после сохранения формы:
 * подсказки перечитываются, ссылка «Заполнено по…» убирается.
 */
export default function AttackTypeField({
  label,
  value,
  onChange,
  onPrefill,
  error,
  resetKey = 0,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  onPrefill: (data: ReportPrefill) => void;
  error?: string;
  resetKey?: number;
}) {
  const { meta } = useApp();
  const [attackTypes, setAttackTypes] = useState<string[]>([]);
  // чем заполнена форма (ссылка под полем); request — номер запроса, чтобы не применить устаревший ответ
  const [prefilled, setPrefilled] = useState<ReportPrefill | null>(null);
  const request = useRef(0);

  useEffect(() => {
    apiGet<string[]>('/reports/attack-types').then(setAttackTypes).catch(() => undefined);
    request.current++;
    setPrefilled(null);
  }, [resetKey]);

  async function load(attackType: string) {
    const current = ++request.current;
    let data: ReportPrefill | null = null;
    try {
      data = await apiGet<ReportPrefill | null>(`/reports/prefill?attack_type=${encodeURIComponent(attackType)}`);
    } catch {
      return;
    }
    if (current !== request.current || !data) return;
    setPrefilled(data);
    onPrefill(data);
  }

  function change(next: string) {
    onChange(next);
    const known = attackTypes.find((t) => sameAttackType(t, next));
    if (!known) {
      request.current++;
      setPrefilled(null);
    } else if (!prefilled || !sameAttackType(prefilled.attack_type, known)) {
      load(known);
    }
  }

  return (
    <Field label={label} htmlFor="attack_type" error={error}
           hint={prefilled ? undefined : 'Необязательно. Тип из списка заполнит форму данными последнего '
                                        + 'отчёта или инцидента с этим типом'}>
      <input
        id="attack_type"
        className="input"
        list="attack-types-list"
        placeholder="Выберите или введите тип угрозы"
        autoComplete="off"
        maxLength={100}
        value={value}
        onChange={(e) => change(e.target.value)}
      />
      <datalist id="attack-types-list">
        {attackTypes.map((t) => (
          <option key={t} value={t} />
        ))}
      </datalist>
      {prefilled && (
        <div className="hint">
          Заполнено по{' '}
          <Link href={prefilled.source === 'report' ? `/reports/${prefilled.id}` : `/incidents/${prefilled.id}`}
                target="_blank">
            {prefilled.source === 'report' ? 'отчёту' : 'инциденту'} #{prefilled.id}
          </Link>{' '}
          от {formatDateTime(prefilled.detection_date, meta.time_zone)}
        </div>
      )}
    </Field>
  );
}
