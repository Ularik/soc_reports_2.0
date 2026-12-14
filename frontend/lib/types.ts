export type RiskLevel = 'Критическая' | 'Высокая' | 'Средняя' | 'Низкая';
export type NoticeLevel = 'success' | 'warning' | 'error' | 'info';

export interface Notice {
  level: NoticeLevel;
  text: string;
}

export interface Meta {
  time_zone: string;
  risk_levels: RiskLevel[];
  detection_tools: { value: string; label: string }[];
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

export interface Pattern {
  id: number;
  name: string;
  country: string | null;
  attack_type: string | null;
  description: string | null;
  methods: string | null;
  detection_tool: string | null;
  protocols_ports: string | null;
  risk_assessment: RiskLevel;
  potential_impact: string | null;
  data_or_payload: string | null;
  response_actions: string | null;
}

export interface Report {
  id: number;
  detection_date: string;
  created_date: string;
  country: string | null;
  organization: Organization | null;
  pattern_id: number | null;
  user: { id: number; username: string; display_name: string } | null;
  attack_type: string | null;
  source_ip: string;
  destination_ip: string;
  detection_tool: string;
  cve: string | null;
  host: string | null;
  short_description: string;
  methods: string;
  protocols_ports: string;
  potential_impact: string;
  risk_assessment: RiskLevel;
  data_or_payload: string;
  response_actions: string;
}

export interface ReportListItem {
  id: number;
  detection_date: string;
  attack_type: string | null;
  source_ip: string;
  destination_ip: string;
  detection_tool: string;
  risk_assessment: RiskLevel;
  organization: Organization | null;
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
