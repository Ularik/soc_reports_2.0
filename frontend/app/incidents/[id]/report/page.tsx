'use client';

import { useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import { ApiError, apiGet } from '@/lib/api';
import type { Incident } from '@/lib/types';
import ReportForm from '@/components/ReportForm';

/** Новый отчёт к инциденту: ключевые поля заполнены из инцидента, автоотправки нет. */
export default function NewIncidentReportPage() {
  const { id } = useParams<{ id: string }>();
  const [incident, setIncident] = useState<Incident | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    apiGet<Incident>(`/incidents/${id}`)
      .then(setIncident)
      .catch((err) => setError(err instanceof ApiError ? err.message : 'Не удалось загрузить инцидент'));
  }, [id]);

  if (error) return <div className="alert alert-error">{error}</div>;
  if (!incident) return <p className="muted">Загрузка…</p>;
  return <ReportForm incident={incident} />;
}
