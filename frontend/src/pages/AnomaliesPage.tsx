import { useState } from 'react';
import { Link } from 'react-router-dom';

import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import Pagination from '../components/Pagination';
import StatCard from '../components/StatCard';
import { apiFetch } from '../lib/api';
import { formatDate, formatNumber, signalLabel } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { AnomalyItem, Paginated } from '../types';

interface AnomalyStats {
  total: number;
  average_score: number;
  top_entities: { value: string; count: number }[];
  by_signal: Record<string, number>;
}

export default function AnomaliesPage() {
  const [entityType, setEntityType] = useState('');
  const [signal, setSignal] = useState('');
  const [offset, setOffset] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const limit = 25;

  const params = new URLSearchParams({ limit: String(limit), offset: String(offset), hours: String(24 * 14) });
  if (entityType) params.set('entity_type', entityType);
  if (signal) params.set('signal', signal);

  const { data: stats, reload: reloadStats } = useApi<AnomalyStats>('/anomalies/stats');
  const { data, loading, error } = useApi<Paginated<AnomalyItem>>(`/anomalies?${params.toString()}`);

  const promote = async (anomaly: AnomalyItem) => {
    setBusy(anomaly.id);
    setMessage(null);
    try {
      const incident = await apiFetch<{ id: string }>(`/anomalies/${anomaly.id}/promote`, { method: 'POST' });
      setMessage(`أُنشئ/رُبط حادث: ${incident.id}`);
      await reloadStats();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر ترقية الشذوذ');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">STATISTICAL + ML ANOMALY DETECTION</div>
          <h1>كشف الشذوذ</h1>
          <p>خط أساس لكل كيان وإشارات نموذج حركة الشبكة، مع درجات قابلة للتفسير.</p>
        </div>
      </div>

      <div className="stat-grid stat-grid--4">
        <StatCard label="شذوذ في 14 يوم" value={stats?.total ?? 0} tone="warn" />
        <StatCard label="متوسط درجة الشذوذ" value={stats?.average_score ?? 0} tone="danger" />
        <StatCard label="أعلى كيان" value={stats?.top_entities[0]?.value ?? '—'} hint={stats?.top_entities[0] ? `${stats.top_entities[0].count} إشارة` : undefined} tone="neutral" />
        <StatCard label="إشارات مختلفة" value={Object.keys(stats?.by_signal ?? {}).length} tone="accent" />
      </div>

      {message ? <div className="alert alert--info">{message}</div> : null}

      <section className="card filter-card">
        <div className="filters">
          <label className="field field--inline">
            <span>نوع الكيان</span>
            <select value={entityType} onChange={(event) => { setEntityType(event.target.value); setOffset(0); }}>
              <option value="">الكل</option>
              <option value="source_ip">عنوان IP</option>
              <option value="host">مضيف</option>
              <option value="user">مستخدم</option>
            </select>
          </label>
          <label className="field field--inline">
            <span>الإشارة</span>
            <select value={signal} onChange={(event) => { setSignal(event.target.value); setOffset(0); }}>
              <option value="">الكل</option>
              <option value="events_per_bucket">كثافة أحداث</option>
              <option value="auth_failures_per_bucket">إخفاقات مصادقة</option>
              <option value="ml_network_flow">شذوذ حركة شبكة (ML)</option>
            </select>
          </label>
        </div>
      </section>

      {loading && !data ? <Loading /> : null}
      {error ? <div className="alert alert--error">{error}</div> : null}

      <section className="card">
        {data && data.items.length === 0 ? <EmptyState title="لا شذوذ مسجّل" hint="يحتاج المحرك إلى خط أساس من عدة نوافذ زمنية قبل الإطلاق." /> : null}
        {data && data.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>الكيان</th>
                    <th>الإشارة</th>
                    <th>الدرجة</th>
                    <th>المشاهد</th>
                    <th>المتوسط</th>
                    <th>الانحراف</th>
                    <th>النافذة</th>
                    <th>الحادث</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((anomaly) => (
                    <tr key={anomaly.id}>
                      <td><code>{anomaly.entity_value}</code><div className="table-sub">{anomaly.entity_type}</div></td>
                      <td>{signalLabel(anomaly.signal)}</td>
                      <td><span className={`score score--${anomaly.score >= 5 ? 'critical' : 'high'}`}>{anomaly.score}</span></td>
                      <td>{anomaly.observed}</td>
                      <td>{anomaly.baseline_mean}</td>
                      <td>{anomaly.baseline_std}</td>
                      <td>{formatDate(anomaly.bucket_start)}</td>
                      <td>{anomaly.incident_id ? <Link className="table-link" to={`/incidents/${anomaly.incident_id}`}>عرض</Link> : '—'}</td>
                      <td>
                        <button type="button" className="btn btn--ghost btn--small" disabled={busy === anomaly.id || Boolean(anomaly.incident_id)} onClick={() => void promote(anomaly)}>
                          ترقية
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} />
          </>
        ) : null}
      </section>

      <div className="grid grid--2">
        <section className="card">
          <div className="card__head"><div><h2>أعلى الكيانات</h2><span>عدد إشارات الشذوذ</span></div></div>
          {stats && stats.top_entities.length > 0 ? (
            <div className="rank-list">
              {stats.top_entities.map((item) => (
                <div className="rank-list__item" key={item.value}><code>{item.value}</code><strong>{item.count}</strong></div>
              ))}
            </div>
          ) : <EmptyState title="لا بيانات" />}
        </section>
        <section className="card">
          <div className="card__head"><div><h2>توزيع الإشارات</h2><span>حسب النوع</span></div></div>
          {stats ? (
            <div className="rank-list">
              {Object.entries(stats.by_signal).map(([key, count]) => (
                <div className="rank-list__item" key={key}><span>{signalLabel(key)}</span><strong>{formatNumber(count)}</strong></div>
              ))}
            </div>
          ) : null}
        </section>
      </div>
    </div>
  );
}
