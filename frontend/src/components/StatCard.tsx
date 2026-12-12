import { formatNumber } from '../lib/format';

interface Props {
  label: string;
  value: number | string;
  hint?: string;
  tone?: 'accent' | 'danger' | 'warn' | 'good' | 'neutral';
}

export default function StatCard({ label, value, hint, tone = 'neutral' }: Props) {
  return (
    <div className={`stat-card stat-card--${tone}`}>
      <div className="stat-card__label">{label}</div>
      <div className="stat-card__value">{typeof value === 'number' ? formatNumber(value) : value}</div>
      {hint ? <div className="stat-card__hint">{hint}</div> : null}
    </div>
  );
}
