import { FormEvent, useState } from 'react';
import { Link, useParams } from 'react-router-dom';

import { RiskMeter, SeverityBadge, StatusBadge, Tag } from '../components/Badge';
import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import { apiFetch, getStoredUser } from '../lib/api';
import { formatDate, relativeTime, severityLabel, sourceLabel } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { IncidentItem } from '../types';

const statuses = ['new', 'triaged', 'investigating', 'contained', 'closed', 'false_positive'];
const severities = ['critical', 'high', 'medium', 'low', 'info'];

export default function IncidentDetailPage() {
  const { incidentId } = useParams();
  const role = getStoredUser()?.role;
  const canWrite = role === 'admin' || role === 'analyst';
  const { data, loading, error, reload } = useApi<IncidentItem>(incidentId ? `/incidents/${incidentId}` : null);
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');
  const [assignee, setAssignee] = useState('');
  const [note, setNote] = useState('');
  const [eventId, setEventId] = useState('');
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  if (loading && !data) return <Loading />;
  if (error) return <div className="alert alert--error">{error}</div>;
  if (!data) return <EmptyState title="الحادث غير موجود" />;

  const currentStatus = status || data.status;
  const currentSeverity = severity || data.severity;
  const currentAssignee = assignee || data.assignee || '';

  const save = async () => {
    setBusy(true);
    setActionError(null);
    try {
      await apiFetch(`/incidents/${data.id}`, {
        method: 'PATCH',
        body: { status: currentStatus, severity: currentSeverity, assignee: currentAssignee },
      });
      setStatus('');
      setSeverity('');
      setAssignee('');
      await reload();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'تعذّر التحديث');
    } finally {
      setBusy(false);
    }
  };

  const linkEvent = async (event: FormEvent) => {
    event.preventDefault();
    if (!eventId.trim()) return;
    setBusy(true);
    setActionError(null);
    try {
      await apiFetch(`/incidents/${data.id}/events`, {
        method: 'POST',
        body: { ids: [eventId.trim()] },
      });
      setEventId('');
      await reload();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'تعذّر ربط الحدث');
    } finally {
      setBusy(false);
    }
  };

  const unlinkEvent = async (linkedId: string) => {
    setBusy(true);
    setActionError(null);
    try {
      await apiFetch(`/incidents/${data.id}/events/${linkedId}`, { method: 'DELETE' });
      await reload();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'تعذّر فصل الحدث');
    } finally {
      setBusy(false);
    }
  };

  const addNote = async (event: FormEvent) => {
    event.preventDefault();
    if (!note.trim()) return;
    setBusy(true);
    setActionError(null);
    try {
      await apiFetch(`/incidents/${data.id}/notes`, { method: 'POST', body: { body: note } });
      setNote('');
      await reload();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'تعذّر إضافة الملاحظة');
    } finally {
      setBusy(false);
    }
  };

  const exportBundle = async () => {
    const bundle = await apiFetch<Record<string, unknown>>(`/incidents/${data.id}/export`);
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `incident-${data.id}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">INCIDENT · {data.incident_key}</div>
          <h1>{data.title}</h1>
          <p>{data.description ?? 'لا يوجد وصف مسجّل.'}</p>
        </div>
        <div className="page-head__actions">
          <Link className="btn btn--ghost" to="/incidents">رجوع</Link>
          <button type="button" className="btn btn--ghost" onClick={() => void exportBundle()}>تصدير للمشروع 3</button>
        </div>
      </div>

      {actionError ? <div className="alert alert--error">{actionError}</div> : null}

      <div className="incident-grid">
        <section className="card incident-summary">
          <div className="incident-summary__top">
            <SeverityBadge value={data.severity} />
            <StatusBadge value={data.status} />
            <span className="muted">{sourceLabel(data.source)}</span>
          </div>
          <RiskMeter value={data.risk_score} />
          <dl className="kv">
            <div><dt>الكيان</dt><dd><code>{data.entity_value ?? '—'}</code> {data.entity_type ? <span className="muted">({data.entity_type})</span> : null}</dd></div>
            <div><dt>القاعدة</dt><dd><code>{data.rule_id ?? '—'}</code></dd></div>
            <div><dt>عدد الأحداث</dt><dd>{data.event_count}</dd></div>
            <div><dt>الثقة</dt><dd>{data.confidence}%</dd></div>
            <div><dt>أول ظهور</dt><dd>{formatDate(data.first_seen)}</dd></div>
            <div><dt>آخر نشاط</dt><dd>{formatDate(data.last_seen)}</dd></div>
            <div><dt>المسؤول</dt><dd>{data.assignee ?? 'غير مُسند'}</dd></div>
          </dl>

          {canWrite ? <div className="incident-actions">
            <label className="field">
              <span>تغيير الحالة</span>
              <select value={currentStatus} onChange={(event) => setStatus(event.target.value)}>
                {statuses.map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
            </label>
            <label className="field">
              <span>الخطورة</span>
              <select value={currentSeverity} onChange={(event) => setSeverity(event.target.value)}>
                {severities.map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
            </label>
            <label className="field">
              <span>الإسناد</span>
              <input value={currentAssignee} onChange={(event) => setAssignee(event.target.value)} placeholder="اسم المحلل" />
            </label>
            <button type="button" className="btn btn--primary" disabled={busy} onClick={() => void save()}>حفظ</button>
          </div> : null}
        </section>

        <section className="card">
          <div className="card__head">
            <div><h2>تصنيف ATT&amp;CK</h2><span>التكتيكات والتقنيات المرتبطة</span></div>
          </div>
          <div className="mitre-tags">
            {data.mitre_tactics.map((tactic) => <Tag key={tactic} tone="accent">{tactic}</Tag>)}
            {data.mitre_techniques.map((technique) => <Tag key={technique}>{technique}</Tag>)}
            {data.mitre_tactics.length + data.mitre_techniques.length === 0 ? <span className="muted">لا تصنيف</span> : null}
          </div>
          <div className="card__divider" />
          <div className="card__head">
            <div><h2>خط الزمن</h2><span>الأحداث والملاحظات</span></div>
          </div>
          {data.timeline && data.timeline.length > 0 ? (
            <ol className="timeline">
              {data.timeline.map((item, index) => (
                <li key={`${item.type}-${item.timestamp}-${index}`} className={`timeline__item timeline__item--${item.type}`}>
                  <div className="timeline__marker" />
                  <div className="timeline__body">
                    <div className="timeline__meta">
                      <span>{item.type === 'note' ? 'ملاحظة' : 'حدث'}</span>
                      <span>{formatDate(item.timestamp)}</span>
                      {item.actor ? <span>{item.actor}</span> : null}
                    </div>
                    <p>{item.title}</p>
                  </div>
                </li>
              ))}
            </ol>
          ) : <EmptyState title="لا عناصر في الخط الزمني" />}
        </section>
      </div>

      <section className="card">
        <div className="card__head">
          <div><h2>ملاحظات التحقيق</h2><span>{data.notes?.length ?? 0} ملاحظة</span></div>
        </div>
        {canWrite ? (
          <form className="note-form" onSubmit={addNote}>
            <textarea
              value={note}
              onChange={(event) => setNote(event.target.value)}
              placeholder="أضف ملاحظة تحقيق، خطوة احتواء، أو تقييم أولي…"
              rows={3}
            />
            <button type="submit" className="btn btn--primary" disabled={busy || !note.trim()}>إضافة ملاحظة</button>
          </form>
        ) : null}
        {data.notes && data.notes.length > 0 ? (
          <div className="notes">
            {data.notes.map((item) => (
              <article className="note" key={item.id}>
                <header>
                  <strong>{item.author}</strong>
                  <span>{relativeTime(item.created_at)}</span>
                </header>
                <p>{item.body}</p>
              </article>
            ))}
          </div>
        ) : <EmptyState title="لا ملاحظات بعد" />}
      </section>

      <section className="card">
        <div className="card__head">
          <div><h2>الأحداث المرتبطة</h2><span>آخر {data.events?.length ?? 0} حدث</span></div>
        </div>
        {canWrite ? (
          <form className="inline-form" onSubmit={linkEvent}>
            <input value={eventId} onChange={(event) => setEventId(event.target.value)} placeholder="event_id لربط حدث يدوياً" />
            <button type="submit" className="btn btn--ghost" disabled={busy || !eventId.trim()}>ربط حدث</button>
          </form>
        ) : null}
        {data.events && data.events.length > 0 ? (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>الوقت</th>
                  <th>المصدر</th>
                  <th>الخطورة</th>
                  <th>القاعدة</th>
                  <th>المضيف</th>
                  <th>المستخدم</th>
                  <th>العنوان</th>
                  <th>الرسالة</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.events.map((event) => (
                  <tr key={event.event_id}>
                    <td>{formatDate(event.timestamp)}</td>
                    <td>{event.source_type}</td>
                    <td><SeverityBadge value={event.severity_label} /></td>
                    <td><code>{event.rule_id ?? '—'}</code></td>
                    <td>{event.host_name ?? '—'}</td>
                    <td>{event.user_name ?? '—'}</td>
                    <td><code>{event.source_ip ?? '—'}</code></td>
                    <td className="cell-text">{event.message ?? '—'}</td>
                    <td>{canWrite ? <button type="button" className="btn btn--ghost btn--small" disabled={busy} onClick={() => void unlinkEvent(event.event_id)}>فصل</button> : null}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <EmptyState title="لا أحداث مرتبطة" />}
        <div className="muted small">آخر تحديث {relativeTime(data.updated_at)} · الخطورة المعروضة {severityLabel(data.severity)}</div>
      </section>
    </div>
  );
}
