'use client';

import { useEffect, useId, useState } from 'react';
import { apiGet } from '@/lib/api';
import type { Tag } from '@/lib/types';

/** Как normalize.tag на бэкенде: 'TLP : Amber' -> 'tlp:amber'. */
export function normalizeTag(value: string): string {
  return value.trim().replace(/\s+/g, ' ').toLowerCase().replace(/\s*:\s*/g, ':');
}

/** Ввод тегов: Enter, запятая или выбор из подсказок добавляют тег, × — удаляет. */
export default function TagInput({
  id,
  value,
  onChange,
  placeholder = 'tlp:amber, mitre:t1190, scan…',
}: {
  id?: string;
  value: string[];
  onChange: (tags: string[]) => void;
  placeholder?: string;
}) {
  const listId = useId();
  const [draft, setDraft] = useState('');
  const [known, setKnown] = useState<Tag[]>([]);

  useEffect(() => {
    apiGet<Tag[]>('/tags').then(setKnown).catch(() => undefined);
  }, []);

  function add(raw: string) {
    const names = raw.split(',').map(normalizeTag).filter(Boolean);
    const next = [...value];
    for (const name of names) if (!next.includes(name)) next.push(name);
    if (next.length !== value.length) onChange(next);
    setDraft('');
  }

  function keyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if ((e.key === 'Enter' || e.key === ',') && draft.trim()) {
      e.preventDefault();
      add(draft);
    } else if (e.key === 'Backspace' && !draft && value.length) {
      onChange(value.slice(0, -1));
    }
  }

  function change(text: string) {
    // выбор из datalist приходит целым значением — добавляем сразу
    if (known.some((t) => t.name === text)) add(text);
    else setDraft(text);
  }

  return (
    <div className="tag-input">
      {value.map((name) => (
        <span key={name} className="tag">
          {name}
          <button type="button" className="tag-remove" aria-label={`Убрать тег ${name}`}
                  onClick={() => onChange(value.filter((t) => t !== name))}>
            ×
          </button>
        </span>
      ))}
      <input
        id={id}
        className="tag-input-field"
        list={listId}
        value={draft}
        placeholder={value.length ? '' : placeholder}
        autoComplete="off"
        onChange={(e) => change(e.target.value)}
        onKeyDown={keyDown}
        onBlur={() => draft.trim() && add(draft)}
      />
      <datalist id={listId}>
        {known.filter((t) => !value.includes(t.name)).map((t) => (
          <option key={t.id} value={t.name} />
        ))}
      </datalist>
    </div>
  );
}

export function TagList({ tags }: { tags: { name: string }[] }) {
  if (!tags.length) return <span className="muted">—</span>;
  return (
    <span className="tag-list">
      {tags.map((t) => (
        <span key={t.name} className="tag">{t.name}</span>
      ))}
    </span>
  );
}
