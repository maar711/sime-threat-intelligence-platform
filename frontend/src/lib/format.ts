const severityLabels: Record<string, string> = {
  critical: 'حرج',
  high: 'عالي',
  medium: 'متوسط',
  low: 'منخفض',
  info: 'معلومة',
  informational: 'معلومة',
  unknown: 'غير معروف',
};

const statusLabels: Record<string, string> = {
  new: 'جديد',
  triaged: 'تم الفرز',
  investigating: 'قيد التحقيق',
  contained: 'محتوى',
  closed: 'مغلق',
  false_positive: 'إيجابية كاذبة',
  acknowledged: 'مُقرّ',
  in_progress: 'قيد العمل',
};

const sourceLabels: Record<string, string> = {
  correlation: 'ارتباط',
  alert: 'تنبيه',
  cti: 'استخبارات',
  anomaly: 'شذوذ',
  ml: 'ذكاء اصطناعي',
  manual: 'يدوي',
  webhook: 'Webhook',
  pull: 'سحب',
};

const signalLabels: Record<string, string> = {
  events_per_bucket: 'كثافة أحداث',
  auth_failures_per_bucket: 'إخفاقات مصادقة',
  ml_network_flow: 'شذوذ حركة شبكة (ML)',
};

export function severityLabel(value: string | null | undefined): string {
  if (!value) return 'غير معروف';
  return severityLabels[value.toLowerCase()] ?? value;
}

export function statusLabel(value: string | null | undefined): string {
  if (!value) return '—';
  return statusLabels[value] ?? value;
}

export function sourceLabel(value: string | null | undefined): string {
  if (!value) return '—';
  return sourceLabels[value] ?? value;
}

export function signalLabel(value: string): string {
  return signalLabels[value] ?? value;
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat('ar-YE', {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(date);
}

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '0';
  return new Intl.NumberFormat('ar-YE').format(value);
}

export function relativeTime(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  const diff = Date.now() - date.getTime();
  if (Number.isNaN(diff)) return '—';
  const minutes = Math.round(diff / 60000);
  if (Math.abs(minutes) < 1) return 'الآن';
  if (Math.abs(minutes) < 60) return `${minutes} دقيقة`;
  const hours = Math.round(minutes / 60);
  if (Math.abs(hours) < 24) return `${hours} ساعة`;
  const days = Math.round(hours / 24);
  return `${days} يوم`;
}

export function percent(value: number, total: number): number {
  if (!total) return 0;
  return Math.round((value / total) * 100);
}

export function severityClass(value: string | null | undefined): string {
  const normalized = (value ?? '').toLowerCase();
  if (normalized === 'critical') return 'is-critical';
  if (normalized === 'high') return 'is-high';
  if (normalized === 'medium') return 'is-medium';
  if (normalized === 'low') return 'is-low';
  return 'is-info';
}

export function statusClass(value: string | null | undefined): string {
  const normalized = (value ?? '').toLowerCase();
  if (normalized === 'new') return 'is-new';
  if (normalized === 'triaged') return 'is-triaged';
  if (normalized === 'investigating' || normalized === 'in_progress') return 'is-progress';
  if (normalized === 'contained' || normalized === 'acknowledged') return 'is-contained';
  if (normalized === 'false_positive') return 'is-false';
  return 'is-closed';
}

export function compactId(value: string | null | undefined): string {
  if (!value) return '—';
  return value.length > 14 ? `${value.slice(0, 8)}…${value.slice(-4)}` : value;
}
