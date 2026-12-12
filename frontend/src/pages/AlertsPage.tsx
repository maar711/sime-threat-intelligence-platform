import { useState } from 'react';
import { Link } from 'react-router-dom';

import { RiskMeter, SeverityBadge, StatusBadge, Tag } from '../components/Badge';
import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import Pagination from '../components/Pagination';
import { apiFetch, downloadNdjson, getStoredUser } from '../lib/api';
import { formatDate, formatNumber, relativeTime } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { AlertItem, Paginated } from '../types';

const statuses = ['new', 'acknowledged', 'in_progress', 'closed'];

export default function AlertsPage() {
  const role = getStoredUser()?.role;
  const canWrite = role === 'admin' || role === 'analyst';
  const [q, setQ] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [offset, setOffset] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const limit = 25;

  const params = new URLSearchParams({ limit: String(limit), offset: String(offset), hours: String(24 * 7) });
  if (q) params.set('q', q);
  if (severity) params.set('severity', severity);
  if (status) params.set('status', status);
  const query = params.toString();
  const { data, loading, error, reload } = useApi<Paginated<AlertItem>>(`/alerts?${query}`);

  const setAndReset = (setter: (value: string) => void) => (value: string) => {
    setter(value);
    setOffset(0);
  };

  const changeStatus = async (alert: AlertItem, next: string) => {
    setBusy(alert.alert_id);
    setMessage(null);
    try {
      await apiFetch(`/alerts/${alert.alert_id}`, { method: 'PATCH', body: { status: next } });
      await reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر تحديث التنبيه');
    } finally {
      setBusy(null);
    }
  };

  const promote = async (alert: AlertItem) => {
    setBusy(alert.alert_id);
    setMessage(null);
    try {
      const incident = await apiFetch<{ id: string }>(`/alerts/${alert.alert_id}/promote`, { method: 'POST' });
      setMessage(`أُنشئ حادث: ${incident.id}`);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر ترقية التنبيه');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">PROJECT 1 ALERTS</div>
          <h1>التنبيهات الأولية</h1>
          <p>تنبيهات المشروع الأول كما وصلت عبر عقد <code>alert.v1</code>، مع إمكانية الترقية إلى حادث.</p>
        </div>
        <div className="page-head__actions">
          <button
            type="button"
            className="btn btn--ghost"
            onClick={() => void downloadNdjson(`/alerts/export.ndjson?${query}`, 'alerts.ndjson')}
          >
            تصدير NDJSON
          </button>
          <span className="badge is-info">{formatNumber(data?.total ?? 0)} تنبيه</span>
        </div>
      </div>

      <section className="card filter-card">
        <div className="filters">
          <label className="field field--inline">
            <span>بحث</span>
            <input value={q} onChange={(event) => setAndReset(setQ)(event.target.value)} placeholder="العنوان، القاعدة…" />
          </label>
          <label className="field field--inline">
            <span>الخطورة</span>
            <select value={severity} onChange={(event) => setAndReset(setSeverity)(event.target.value)}>
              <option value="">الكل</option>
              <option value="critical">حرج</option>
              <option value="high">عالي</option>
              <option value="medium">متوسط</option>
              <option value="low">منخفض</option>
            </select>
          </label>
          <label className="field field--inline">
            <span>الحالة</span>
            <select value={status} onChange={(event) => setAndReset(setStatus)(event.target.value)}>
              <option value="">الكل</option>
              {statuses.map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
        </div>
      </section>

      {loading && !data ? <Loading /> : null}
      {error ? <div className="alert alert--error">{error}</div> : null}
      {message ? <div className="alert alert--info">{message}</div> : null}

      <section className="card">
        {data && data.items.length === 0 ? <EmptyState title="لا تنبيهات مطابقة" hint="تأكد من اشتراك التنبيهات في المشروع الأول." /> : null}
        {data && data.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>التنبيه</th>
                    <th>الخطورة</th>
                    <th>الخطر</th>
                    <th>القاعدة</th>
                    <th>التكرار</th>
                    <th>الحالة</th>
                    <th>آخر ظهور</th>
                    <th>الإجراءات</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((alert) => (
                    <tr key={alert.alert_id}>
                      <td>
                        <strong>{alert.title}</strong>
                        <div className="table-sub">{alert.description ?? alert.alert_id}</div>
                        <div className="chip-row">
                          {alert.tags.slice(0, 3).map((tag) => <Tag key={tag} tone="muted">{tag}</Tag>)}
                        </div>
                      </td>
                      <td><SeverityBadge value={alert.severity} /></td>
                      <td><RiskMeter value={alert.risk_score} /></td>
                      <td><code>{alert.rule_id}</code></td>
                      <td>{alert.occurrence_count}</td>
                      <td><StatusBadge value={alert.status} /></td>
                      <td>{formatDate(alert.last_seen)}<div className="table-sub">{relativeTime(alert.last_seen)}</div></td>
                      <td>
                        <div className="row-actions">
                          {canWrite ? (
                            <>
                              <select
                                value={alert.status}
                                disabled={busy === alert.alert_id}
                                onChange={(event) => void changeStatus(alert, event.target.value)}
                              >
                                {statuses.map((item) => <option key={item} value={item}>{item}</option>)}
                              </select>
                              <button type="button" className="btn btn--ghost btn--small" disabled={busy === alert.alert_id} onClick={() => void promote(alert)}>
                                ترقية
                              </button>
                            </>
                          ) : null}
                          {alert.event_id ? (
                            <Link className="btn btn--ghost btn--small" to={`/events?focus=${alert.event_id}`}>الحدث</Link>
                          ) : null}
                        </div>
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
    </div>
  );
}
