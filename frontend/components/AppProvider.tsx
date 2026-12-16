'use client';

import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';
import { apiGet } from '@/lib/api';
import type { Meta, Notice, User } from '@/lib/types';

const DEFAULT_META: Meta = {
  time_zone: 'UTC',
  risk_levels: ['Критическая', 'Высокая', 'Средняя', 'Низкая'],
  detection_tools: [
    { value: 'WAF', label: 'WAF' },
    { value: 'IPS', label: 'IPS' },
    { value: 'EDR', label: 'EDR' },
    { value: 'SIEM', label: 'SIEM' },
    { value: 'Other', label: 'Другое' },
  ],
  incident_statuses: [
    { value: 'new', label: 'Новый' },
    { value: 'in_progress', label: 'В работе' },
    { value: 'resolved', label: 'Закрыт' },
    { value: 'false_positive', label: 'Ложное срабатывание' },
  ],
};

interface Toast extends Notice {
  id: number;
}

interface AppContextValue {
  meta: Meta;
  user: User | null;
  setUser: (user: User | null) => void;
  notify: (notice: Notice | Notice[]) => void;
}

const AppContext = createContext<AppContextValue | null>(null);

export function useApp() {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp вне AppProvider');
  return ctx;
}

const TOAST_TTL = 10000;

export default function AppProvider({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [meta, setMeta] = useState<Meta>(DEFAULT_META);
  const [user, setUser] = useState<User | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const nextId = useRef(1);

  const dismiss = useCallback((id: number) => {
    setToasts((items) => items.filter((t) => t.id !== id));
  }, []);

  const notify = useCallback(
    (notice: Notice | Notice[]) => {
      const list = Array.isArray(notice) ? notice : [notice];
      const created = list.map((n) => ({ ...n, id: nextId.current++ }));
      setToasts((items) => [...items, ...created]);
      for (const t of created) setTimeout(() => dismiss(t.id), TOAST_TTL);
    },
    [dismiss],
  );

  useEffect(() => {
    apiGet<Meta>('/meta').then(setMeta).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (pathname === '/login' || user) return;
    apiGet<User>('/auth/me').then(setUser).catch(() => undefined);
  }, [pathname, user]);

  return (
    <AppContext.Provider value={{ meta, user, setUser, notify }}>
      {children}
      <div className="toasts" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.level}`} role="alert">
            <span>{t.text}</span>
            <button type="button" className="toast-close" aria-label="Закрыть" onClick={() => dismiss(t.id)}>
              ×
            </button>
          </div>
        ))}
      </div>
    </AppContext.Provider>
  );
}
