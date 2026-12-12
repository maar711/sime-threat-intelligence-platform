import { FormEvent, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';

import { RiskMeter, SeverityBadge, StatusBadge } from '../components/Badge';
import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import Pagination from '../components/Pagination';
import { apiFetch, getStoredUser } from '../lib/api';
import { formatDate, sourceLabel } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { IncidentItem, Paginated } from '../types';

const statuses = ['new', 'triaged', 'investigating', 'contained', 'closed', 'false_positive'];
const severities = ['critical', 'high', 'medium', 'low'];
const sources = ['correlation', 'alert', 'cti', 'anomaly', 'ml', 'manual'];

export default function IncidentsPage() {
  const navigate = useNavigate();
  const role = getStoredUser()?.role;
  const canWrite = role === 'admin' || role === 'analyst';
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('');
  const [sort, setSort] = useState('updated');
  const [offset, setOffset] = useState(0);
  const [showForm, setShowForm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [form, setForm] = useState({
    title: '',
    description: '',
    severity: 'medium',
    assignee: '',
    entity_type: '',
    entity_value: '',
    mitre_techniques: '',
  });
  const limit = 25;

  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
    sort,
    hours: String(24 * 30),
  });
  if (q) params.set('q', q);
  if (status) params.set('status', status);
  if (severity) params.set('severity', severity);
  if (source) params.set('source', source);

  const { data, loading, error } = useApi<Paginated<IncidentItem>>(`/incidents?${params.toString()}`);

  const update = (setter: (value: string) => void) => (value: string) => {
    setter(value);
    setOffset(0);
  };

  const createIncident = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      const created = await apiFetch<IncidentItem>('/incidents', {
        method: 'POST',
        body: {
          title: form.title,
          description: form.description || null,
          severity: form.severity,
          assignee: form.assignee || null,
          entity_type: form.entity_type || null,
          entity_value: form.entity_value || null,
          mitre_techniques: form.mitre_techniques
            .split(',')
            .map((item) => item.trim())
            .filter(Boolean),
        },
      });
      navigate(`/incidents/${created.id}`);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر إنشاء الحادث');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">INCIDENT MANAGEMENT</div>
          <h1>الحوادث</h1>
          <p>حوادث ناتجة عن الارتباط الزمني، التنبيهات، مطابقات CTI، أو الشذوذ الإحصائي.</p>
        </div>
        <div className="page-head__actions">
          {canWrite ? (
            <button type="button" className="btn btn--primary" onClick={() => setShowForm((value) => !value)}>
              {showForm ? 'إلغاء' : 'حادث جديد'}
            </button>
          ) : null}
          <span className="badge is-info">{data?.total ?? 0} حادث</span>
        </div>
      </div>

      {message ? <div className="alert alert--error">{message}</div> : null}

      {canWrite && showForm ? (
        <section className="card">
          <div className="card__head">
            <div><h2>إنشاء حادث يدوي</h2><span>للتحقيقات التي لا تغطيها قواعد الارتباط</span></div>
          </div>
          <form className="form-grid" onSubmit={createIncident}>
            <label className="field field--wide"><span>العنوان</span><input value={form.title} onChange={(event) => setForm({ ...form, title: event.target.value })} required minLength={3} /></label>
            <label className="field field--wide"><span>الوصف</span><textarea value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} rows={3} /></label>
            <label className="field"><span>الخطورة</span><select value={form.severity} onChange={(event) => setForm({ ...form, severity: event.target.value })}>{severities.map((item) => <option key={item} value={item}>{item}</option>)}</select></label>
            <label className="field"><span>المسؤول</span><input value={form.assignee} onChange={(event) => setForm({ ...form, assignee: event.target.value })} /></label>
            <label className="field"><span>نوع الكيان</span><input value={form.entity_type} onChange={(event) => setForm({ ...form, entity_type: event.target.value })} placeholder="host / source_ip / user" /></label>
            <label className="field"><span>قيمة الكيان</span><input value={form.entity_value} onChange={(event) => setForm({ ...form, entity_value: event.target.value })} /></label>
            <label className="field field--wide"><span>تقنيات ATT&amp;CK (فاصلة)</span><input value={form.mitre_techniques} onChange={(event) => setForm({ ...form, mitre_techniques: event.target.value })} placeholder="T1110, T1059" /></label>
            <div className="form-actions"><button type="submit" className="btn btn--primary" disabled={busy || !form.title.trim()}>إنشاء الحادث</button></div>
          </form>
        </section>
      ) : null}

      <section className="card filter-card">
        <div className="filters">
          <label className="field field--inline">
            <span>بحث</span>
            <input value={q} onChange={(event) => update(setQ)(event.target.value)} placeholder="العنوان، الكيان، القاعدة…" />
          </label>
          <label className="field field--inline">
            <span>الحالة</span>
            <select value={status} onChange={(event) => update(setStatus)(event.target.value)}>
              <option value="">الكل</option>
              {statuses.map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
          <label className="field field--inline">
            <span>الخطورة</span>
            <select value={severity} onChange={(event) => update(setSeverity)(event.target.value)}>
              <option value="">الكل</option>
              {severities.map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
          <label className="field field--inline">
            <span>المصدر</span>
            <select value={source} onChange={(event) => update(setSource)(event.target.value)}>
              <option value="">الكل</option>
              {sources.map((item) => <option key={item} value={item}>{sourceLabel(item)}</option>)}
            </select>
          </label>
          <label className="field field--inline">
            <span>الترتيب</span>
            <select value={sort} onChange={(event) => update(setSort)(event.target.value)}>
              <option value="updated">آخر تحديث</option>
              <option value="risk">درجة الخطر</option>
              <option value="last_seen">آخر نشاط</option>
            </select>
          </label>
        </div>
      </section>

      {loading && !data ? <Loading /> : null}
      {error ? <div className="alert alert--error">{error}</div> : null}

      <section className="card">
        {data && data.items.length === 0 ? <EmptyState title="لا حوادث مطابقة" hint="جرّب توسيع الفترة أو إزالة الفلاتر." /> : null}
        {data && data.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>الحادث</th>
                    <th>الخطورة</th>
                    <th>الحالة</th>
                    <th>الخطر</th>
                    <th>المصدر</th>
                    <th>الكيان</th>
                    <th>ATT&amp;CK</th>
                    <th>أحداث</th>
                    <th>آخر نشاط</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((incident) => (
                    <tr key={incident.id}>
                      <td>
                        <Link className="table-link" to={`/incidents/${incident.id}`}>{incident.title}</Link>
                        <div className="table-sub">{incident.rule_id ?? incident.incident_key}</div>
                      </td>
                      <td><SeverityBadge value={incident.severity} /></td>
                      <td><StatusBadge value={incident.status} /></td>
                      <td><RiskMeter value={incident.risk_score} /></td>
                      <td>{sourceLabel(incident.source)}</td>
                      <td><code>{incident.entity_value ?? '—'}</code></td>
                      <td>
                        <div className="chip-row">
                          {incident.mitre_techniques.slice(0, 3).map((item) => <span className="chip" key={item}>{item}</span>)}
                          {incident.mitre_techniques.length === 0 ? '—' : null}
                        </div>
                      </td>
                      <td>{incident.event_count}</td>
                      <td>{formatDate(incident.last_seen)}</td>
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
