export interface User {
  id: string;
  username: string;
  email: string;
  role: 'admin' | 'analyst' | 'hunter' | 'viewer';
  is_active: boolean;
  created_at: string | null;
  last_login_at: string | null;
}

export interface IocMatch {
  id?: string;
  event_id?: string;
  created_at?: string;
  ioc_id: string;
  ioc_type: string;
  value: string;
  matched_field: string;
  matched_value: string;
  source: string;
  severity: string;
  confidence: number;
  tags: string[];
}

export interface EventItem {
  event_id: string;
  timestamp: string;
  ingest_timestamp: string;
  source_type: string;
  severity: number;
  severity_label: string;
  risk_score: number;
  host_name: string | null;
  user_name: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  destination_port: number | null;
  protocol: string | null;
  dns_question: string | null;
  rule_id: string | null;
  rule_name: string | null;
  rule_groups: string[];
  mitre_ids: string[];
  action: string | null;
  categories: string[];
  outcome: string | null;
  message: string | null;
  tags: string[];
  ioc_matches: IocMatch[];
  anomaly_score: number;
  batch_id: string | null;
  created_at: string;
  payload?: Record<string, unknown>;
  related_incidents?: IncidentItem[];
}

export interface AlertItem {
  alert_id: string;
  event_id: string | null;
  rule_id: string;
  rule_level: number | null;
  title: string;
  description: string | null;
  severity: string;
  severity_score: number | null;
  risk_score: number;
  confidence: number | null;
  status: string;
  occurrence_count: number;
  first_seen: string;
  last_seen: string;
  updated_at: string;
  tags: string[];
  mitre_ids: string[];
  payload: Record<string, unknown>;
  event?: Partial<EventItem>;
}

export interface IncidentItem {
  id: string;
  incident_key: string;
  title: string;
  description: string | null;
  source: string;
  severity: string;
  risk_score: number;
  confidence: number;
  status: string;
  assignee: string | null;
  rule_id: string | null;
  mitre_tactics: string[];
  mitre_techniques: string[];
  entity_type: string | null;
  entity_value: string | null;
  event_count: number;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  notes_count?: number;
  events?: EventItem[];
  notes?: Note[];
  timeline?: TimelineItem[];
}

export interface Note {
  id: string;
  incident_id: string;
  author: string;
  body: string;
  created_at: string;
}

export interface TimelineItem {
  type: 'event' | 'note';
  timestamp: string;
  title: string;
  actor?: string;
  severity?: string;
  event_id?: string;
}

export interface DashboardData {
  generated_at: string;
  kpis: {
    events_total: number;
    events_24h: number;
    events_per_hour: number;
    eps: number;
    alerts_total: number;
    alerts_24h: number;
    incidents_total: number;
    incidents_open: number;
    critical_open: number;
    anomalies_24h: number;
    ml_anomalies_24h: number;
    ioc_matches: number;
    batches_24h: number;
    mitre_coverage_percent: number;
  };
  severity_distribution: Record<string, number>;
  source_distribution: Record<string, number>;
  status_distribution: Record<string, number>;
  timeline: { bucket: string; events: number; incidents: number }[];
  top_techniques: { id: string; name: string; count: number }[];
  top_hosts: { value: string; count: number }[];
  top_source_ips: { value: string; count: number }[];
  recent_incidents: IncidentItem[];
  recent_batches: BatchItem[];
  connector: ConnectorState;
  mitre_summary: {
    tactics: number;
    techniques: number;
    covered_techniques: number;
    coverage_percent: number;
    total_signals: number;
  };
}

export interface BatchItem {
  id: string;
  subscription_id: string | null;
  resource: string;
  channel: string;
  status: string;
  signature_ok: boolean;
  record_count: number;
  event_count: number;
  alert_count: number;
  duplicate_count: number;
  invalid_count: number;
  cursor: string | null;
  remote_addr: string | null;
  error: string | null;
  received_at: string;
}

export interface ConnectorState {
  enabled: boolean;
  base_url: string;
  username: string;
  has_password: boolean;
  has_token: boolean;
  events_subscription_id: string;
  alerts_subscription_id: string;
  events_cursor: string | null;
  alerts_cursor: string | null;
  last_pull_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  records_pulled: number;
  updated_at: string;
}

export interface IOCItem {
  id: string;
  ioc_type: string;
  value: string;
  source: string;
  confidence: number;
  severity: string;
  tags: string[];
  description: string | null;
  is_active: boolean;
  first_seen: string;
  last_seen: string;
  created_at: string;
}

export interface AnomalyItem {
  id: string;
  anomaly_key: string;
  entity_type: string;
  entity_value: string;
  signal: string;
  score: number;
  observed: number;
  baseline_mean: number;
  baseline_std: number;
  bucket_start: string;
  incident_id: string | null;
  created_at: string;
}

export interface MatrixTechnique {
  id: string;
  name: string;
  name_ar: string;
  count: number;
  max_risk: number;
}

export interface MatrixColumn {
  id: string;
  name: string;
  name_ar: string;
  techniques: MatrixTechnique[];
}

export interface MatrixData {
  version: string;
  columns: MatrixColumn[];
  summary: {
    tactics: number;
    techniques: number;
    covered_techniques: number;
    coverage_percent: number;
    total_signals: number;
  };
}

export interface MLMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  fpr: number;
  fnr: number;
  roc_auc: number;
  pr_auc: number;
  threshold: number;
  train_seconds?: number;
  model?: string;
  confusion_matrix?: Record<string, number>;
  total?: number;
  normal?: number;
  attack?: number;
  per_attack_recall?: Record<string, number>;
}

export interface MLStatus {
  enabled: boolean;
  loaded: boolean;
  path: string;
  exists: boolean;
  error: string | null;
  size_bytes?: number;
  model_name?: string;
  model_type?: string;
  threshold?: number;
  metrics?: MLMetrics;
  comparison?: MLMetrics[];
  per_attack_recall?: Record<string, number>;
  feature_names?: string[];
  feature_count?: number;
  numeric_features?: string[];
  categorical_features?: string[];
  top_features?: { feature: string; importance: number }[];
  trained_at?: string;
  sampling?: Record<string, unknown>;
  preparation?: Record<string, unknown>;
  notes?: string[];
}

export interface MLScoreResult {
  status: string;
  error?: string;
  score: number | null;
  is_anomaly: boolean;
  severity?: string;
  label?: string;
  features_used?: number;
  feature_count?: number;
  coverage?: number;
  missing_features?: string[];
  threshold?: number;
  model?: string;
  trained_at?: string;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface HuntResult {
  items: EventItem[];
  total: number;
  limit: number;
  offset: number;
  aggregates: {
    severity: Record<string, number>;
    outcome: Record<string, number>;
    top_hosts: { value: string; count: number }[];
    top_users: { value: string; count: number }[];
    top_source_ips: { value: string; count: number }[];
    top_rules: { value: string; count: number }[];
    top_source_types: { value: string; count: number }[];
    timeline: { bucket: string; count: number }[];
  };
  elapsed_ms: number;
  query: Record<string, unknown>;
}

export interface SavedHunt {
  id: string;
  name: string;
  description: string | null;
  query: Record<string, unknown>;
  owner: string;
  created_at: string;
}

export interface AuditItem {
  id: string;
  actor: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  detail: Record<string, unknown>;
  ip_address: string | null;
  created_at: string;
}
