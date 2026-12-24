export type RiskLevel = 'Критическая' | 'Высокая' | 'Средняя' | 'Низкая';
export type NoticeLevel = 'success' | 'warning' | 'error' | 'info';

export interface Notice {
  level: NoticeLevel;
  text: string;
}

export interface Option {
  value: string;
  label: string;
}

export interface Meta {
  time_zone: string;
  risk_levels: RiskLevel[];
  detection_tools: Option[];
  incident_statuses: Option[];
}

export interface User {
  id: number;
  username: string;
  username_ru: string | null;
  display_name: string;
  is_staff: boolean;
  is_superuser: boolean;
}

export interface Organization {
  id: number;
  name_en: string;
  name_ru: string;
}

/** Последний отчёт или инцидент с тем же типом угрозы: им заполняется форма отчёта (GET /reports/prefill). */
export interface ReportPrefill {
  source: 'report' | 'incident';
  id: number;
  incident_id: number | null;
  detection_date: string;
  attack_type: string;
  detection_tool: string;
  risk_assessment: RiskLevel;
  /** только описывающие атаку (комментарий, Data, CVE, payload, URL, хэши…), без IP, страны и хоста */
  attributes: { type: string; value: string; comment: string }[];
  tags: string[];
}

/** Атрибут отчёта: страна, CVE, хост, payload, URL, хэш… (ключевые поля — колонки отчёта) */
export interface ReportAttribute {
  id: number;
  type: string;
  label: string;
  value: string;
  comment: string;
}

export interface Report {
  id: number;
  detection_date: string;
  created_date: string;
  organization: Organization | null;
  user: { id: number; username: string; display_name: string } | null;
  attack_type: string | null;
  source_ip: string;
  destination_ip: string;
  destination_port: number | null;
  incident_id: number | null;
  detection_tool: string;
  attributes: ReportAttribute[];
  risk_assessment: RiskLevel;
  /** false — отчёт инцидента, созданного напрямую: во внешние сервисы отправляется только кнопкой */
  auto_send: boolean;
  /** время последней успешной отправки (null — не отправлялся) */
  database_gov_sent_at: string | null;
  cert_gov_sent_at: string | null;
}

/** POST /database-gov/threat-list, /database-gov/ioc */
export interface DatabaseGovSendResult {
  notices: Notice[];
}

/** GET /database-gov/ioc-options — справочники сервиса для формы IOC */
export interface IocOptions {
  ioc_types: { name: string; value_format: string }[];
  threat_types: { name: string; description: string }[];
  severities: { value: string; label: string }[];
}

/** POST /reports/{id}/send/... */
export interface ReportSendResult {
  report: Report;
  notices: Notice[];
}

export interface ReportListItem {
  id: number;
  detection_date: string;
  attack_type: string | null;
  source_ip: string;
  destination_ip: string;
  destination_port: number | null;
  incident_id: number | null;
  detection_tool: string;
  risk_assessment: RiskLevel;
  organization: Organization | null;
}

// --- инциденты ---

export type IncidentStatus = 'new' | 'in_progress' | 'resolved' | 'false_positive';

export interface Tag {
  id: number;
  name: string;
  namespace: string | null;
  color: string | null;
}

export interface IncidentShort {
  id: number;
  uuid: string;
  title: string;
  status: IncidentStatus;
  severity: RiskLevel;
  source_ip: string;
  destination_ip: string;
  destination_port: number | null;
  attack_type: string | null;
  organization: Organization | null;
  first_seen: string;
  last_seen: string;
  reports_count: number;
}

export interface IncidentListItem extends IncidentShort {
  tags: Tag[];
}

export interface IncidentPage {
  items: IncidentListItem[];
  total: number;
  page: number;
  pages: number;
  page_size: number;
}

/** Совпавшее значение: тип атрибута у этого инцидента и у другого (ip-src может совпасть с ip-dst) */
export interface CorrelationMatch {
  type: string;
  label: string;
  other_type: string;
  other_label: string;
  value: string;
}

export interface CorrelatedIncident {
  incident: IncidentShort;
  matches: CorrelationMatch[];
}

export interface Incident extends IncidentListItem {
  detection_tool: string;
  created_at: string;
  updated_at: string;
  /** время последней успешной отправки в MISP (null — не отправлялся) */
  misp_sent_at: string | null;
}

export interface IncidentReport {
  id: number;
  detection_date: string;
  created_date: string;
  source_ip: string;
  destination_ip: string;
  destination_port: number | null;
  detection_tool: string;
  risk_assessment: RiskLevel;
  /** комментарии отчёта одним текстом */
  comment: string;
  /** false — отчёт инцидента, созданного напрямую: во внешние сервисы отправляется только кнопкой */
  auto_send: boolean;
  /** время последней успешной отправки (null — не отправлялся) */
  database_gov_sent_at: string | null;
  cert_gov_sent_at: string | null;
}

/** Атрибут инцидента (аналог Attribute в MISP) */
export interface IncidentAttribute {
  id: number;
  uuid: string;
  type: string;
  label: string;
  value: string;
  comment: string;
  to_ids: boolean;
  disable_correlation: boolean;
  /** отчёт, из которого взят атрибут; null — добавлен вручную */
  report_id: number | null;
  created_at: string;
}

/** Галочка «корреляция по полю» в карточке инцидента (по типам атрибутов, которые у него есть) */
export interface IncidentCorrelationField {
  type: string;
  label: string;
  /** коррелируют все атрибуты типа */
  enabled: boolean;
  /** коррелирует только часть атрибутов (галочки атрибутов меняли по одной) */
  mixed: boolean;
  /** галочка задана в инциденте, а не взята из справочников */
  custom: boolean;
  /** значение по умолчанию из справочников */
  default: boolean;
}

/** Ответ на любое изменение атрибутов: атрибуты, галочки полей и пересчитанные совпадения */
export interface IncidentAttributes {
  attributes: IncidentAttribute[];
  correlation_fields: IncidentCorrelationField[];
  correlations: CorrelatedIncident[];
}

/** GET /incidents/similar: инцидент с тем же IP и в какой роли IP у него встречается */
export interface SimilarIncident {
  incident: IncidentListItem;
  roles: string[];
}

export interface IncidentDetail extends Incident, IncidentAttributes {
  reports: IncidentReport[];
}

/** POST /incidents/{id}/send/misp */
export interface IncidentSendResult {
  incident: Incident;
  notices: Notice[];
}

/** Тип атрибута из справочника (GET /attribute-types) */
export interface AttributeType {
  name: string;
  label: string;
  misp_type: string;
  category: string;
  /** коррелировать новые атрибуты этого типа по умолчанию */
  correlate_default: boolean;
  to_ids_default: boolean;
}

export interface ReportCreated {
  report: Report;
  incident: IncidentShort;
  incident_created: boolean;
  correlations: CorrelatedIncident[];
  notices: Notice[];
}

export interface ReportPage {
  items: ReportListItem[];
  total: number;
  page: number;
  pages: number;
  page_size: number;
}

export interface SameIpReport {
  id: number;
  created_time: string;
  detection_date: string;
  user: string;
  organization: string;
  attack_type: string;
  destination_ip: string;
  detection_tool: string;
  risk_assessment: string;
}

/** GET /api/ip-check/abuseipdb */
export interface AbuseIpCheck {
  ip: string;
  abuse_confidence_score: number;
  total_reports: number;
  num_distinct_users: number;
  last_reported_at: string | null;
  country_code: string | null;
  country_name: string | null;
  isp: string | null;
  domain: string | null;
  hostnames: string[];
  usage_type: string | null;
  is_tor: boolean;
  is_whitelisted: boolean;
  max_age_days: number;
  url: string;
  /** результат отдельными атрибутами: оценка, жалобы, страна, провайдер и его домен, тип, хосты, ссылка */
  attributes: AbuseIpAttribute[];
  /** категории жалоб тегами 'abuseipdb:…', самые частые первыми */
  category_tags: { tag: string; count: number }[];
}

export interface AbuseIpAttribute {
  type: string;
  value: string;
  comment: string;
}

export interface ChartData {
  labels: (string | null)[];
  data: number[];
  total: number;
}

export interface IpCounts {
  items: { ip: string; countries: { country: string | null; count: number }[] }[];
  total: number;
}

export interface StatUser {
  username: string | null;
  display_name: string | null;
  organizations: Record<string, Partial<Record<RiskLevel, number>>>;
}

export interface MonthlyRow {
  report_id: number;
  source_ip: string;
  destination_ips: string[];
  warning: string | null;
  priority: RiskLevel;
  requests: number;
}
