import { severityClass, severityLabel, statusClass, statusLabel } from '../lib/format';

export function SeverityBadge({ value }: { value: string | null | undefined }) {
  return <span className={`badge ${severityClass(value)}`}>{severityLabel(value)}</span>;
}

export function StatusBadge({ value }: { value: string | null | undefined }) {
  return <span className={`badge ${statusClass(value)}`}>{statusLabel(value)}</span>;
}

export function Tag({ children, tone }: { children: string; tone?: 'accent' | 'danger' | 'muted' }) {
  return <span className={`tag ${tone ? `tag--${tone}` : ''}`}>{children}</span>;
}

export function RiskMeter({ value }: { value: number }) {
  const tone = value >= 90 ? 'critical' : value >= 70 ? 'high' : value >= 45 ? 'medium' : 'low';
  return (
    <div className="risk-meter" title={`درجة الخطر ${value}`}>
      <div className={`risk-meter__fill risk-${tone}`} style={{ width: `${Math.min(100, value)}%` }} />
      <span>{value}</span>
    </div>
  );
}
