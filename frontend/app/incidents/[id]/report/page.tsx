'use client';

import { useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import { ApiError, apiGet } from '@/lib/api';
import type { IncidentDetail } from '@/lib/types';
import ReportForm from '@/components/ReportForm';

/** Новый отчёт к инциденту: ключевые поля, дата и атрибуты — из инцидента, автоотправки нет. */
export default function NewIncidentReportPage() {
  const { id } = useParams<{ id: string }>();
  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    apiGet<IncidentDetail>(`/incidents/${id}`)
      .then(setIncident)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Не удалось загрузить инцидент'));
  }, [id]);

  if (error) return <div className="alert alert-error">{error}</div>;
  if (!incident) return <p className="muted">Загрузка…</p>;
  return <ReportForm incident={incident} />;
}
