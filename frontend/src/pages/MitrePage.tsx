import { useState } from 'react';
import { Link } from 'react-router-dom';

import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import StatCard from '../components/StatCard';
import { formatNumber } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { MatrixData, MatrixTechnique } from '../types';

interface TechniqueDetail {
  technique: MatrixTechnique & { keywords?: string[] };
  tactics: { id: string; name: string; name_ar: string }[];
  incident_count: number;
  incidents: { id: string; title: string; severity: string; status: string; last_seen: string }[];
}

export default function MitrePage() {
  const { data, loading, error } = useApi<MatrixData>('/mitre/matrix');
  const [selected, setSelected] = useState<string | null>(null);
  const { data: detail } = useApi<TechniqueDetail>(selected ? `/mitre/techniques/${selected}` : null);

  if (loading && !data) return <Loading />;
  if (error) return <div className="alert alert--error">{error}</div>;
  if (!data) return <EmptyState title="لا بيانات MITRE" />;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">MITRE ATT&amp;CK · v{data.version}</div>
          <h1>مصفوفة التغطية</h1>
          <p>عدد الإشارات المرتبطة بكل تقنية، مستخرجة من الحوادث والتنبيهات.</p>
        </div>
      </div>

      <div className="stat-grid stat-grid--4">
        <StatCard label="التكتيكات" value={data.summary.tactics} tone="neutral" />
        <StatCard label="التقنيات" value={data.summary.techniques} tone="neutral" />
        <StatCard label="تقنيات مغطاة" value={data.summary.covered_techniques} tone="good" />
        <StatCard label="نسبة التغطية" value={`${data.summary.coverage_percent}%`} hint={`${formatNumber(data.summary.total_signals)} إشارة`} tone="accent" />
      </div>

      <div className={detail ? 'split-layout' : ''}>
        <section className="card matrix-card">
          <div className="matrix-scroll">
            <div className="matrix">
              {data.columns.map((column) => (
                <div className="matrix__column" key={column.id}>
                  <header className="matrix__header">
                    <span>{column.name_ar}</span>
                    <code>{column.id}</code>
                  </header>
                  <div className="matrix__techniques">
                    {column.techniques.map((technique) => (
                      <button
                        type="button"
                        key={`${column.id}-${technique.id}`}
                        className={`matrix__technique ${technique.count > 0 ? 'has-signal' : ''} ${selected === technique.id ? 'is-selected' : ''}`}
                        onClick={() => setSelected(technique.id)}
                        title={technique.name}
                      >
                        <span>{technique.name_ar}</span>
                        <code>{technique.id}</code>
                        {technique.count > 0 ? <strong>{technique.count}</strong> : null}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {detail ? (
          <aside className="card detail-panel">
            <div className="card__head">
              <div><h2>{detail.technique.name_ar}</h2><span><code>{detail.technique.id}</code> · {detail.technique.name}</span></div>
              <button type="button" className="btn btn--ghost" onClick={() => setSelected(null)}>إغلاق</button>
            </div>
            <div className="chip-row">
              {detail.tactics.map((tactic) => <span className="chip" key={tactic.id}>{tactic.name_ar} · {tactic.id}</span>)}
            </div>
            <p className="muted">{detail.incident_count} حادث مرتبط.</p>
            {detail.incidents.length === 0 ? <EmptyState title="لا حوادث مرتبطة" /> : (
              <div className="rank-list">
                {detail.incidents.map((incident) => (
                  <Link className="rank-list__item rank-list__item--link" key={incident.id} to={`/incidents/${incident.id}`}>
                    <div>
                      <span>{incident.title}</span>
                      <small className="muted">{incident.severity} · {incident.status}</small>
                    </div>
                    <code>{incident.id.slice(0, 8)}</code>
                  </Link>
                ))}
              </div>
            )}
            {detail.technique.keywords && detail.technique.keywords.length > 0 ? (
              <div className="detail-panel__section">
                <h3>كلمات المطابقة</h3>
                <div className="chip-row">
                  {detail.technique.keywords.map((keyword) => <span className="chip" key={keyword}>{keyword}</span>)}
                </div>
              </div>
            ) : null}
          </aside>
        ) : null}
      </div>
    </div>
  );
}
