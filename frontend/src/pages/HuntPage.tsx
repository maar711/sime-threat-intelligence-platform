import { FormEvent, useState } from 'react';

import { SeverityBadge } from '../components/Badge';
import EmptyState from '../components/EmptyState';
import { apiFetch } from '../lib/api';
import { formatDate, formatNumber, relativeTime } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { EventItem, HuntResult, SavedHunt } from '../types';

interface FormState {
  q: string;
  host: string;
  user: string;
  sourceIp: string;
  severities: string;
  sourceTypes: string;
  technique: string;
  tag: string;
  outcome: string;
  hours: string;
  limit: string;
}

const initialForm: FormState = {
  q: '',
  host: '',
  user: '',
  sourceIp: '',
  severities: '',
  sourceTypes: '',
  technique: '',
  tag: '',
  outcome: '',
  hours: '24',
  limit: '100',
};

export default function HuntPage() {
  const [form, setForm] = useState<FormState>(initialForm);
  const [result, setResult] = useState<HuntResult | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saveName, setSaveName] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const { data: hunts, reload: reloadHunts } = useApi<SavedHunt[]>('/hunts');

  const set = (key: keyof FormState) => (value: string) => setForm((previous) => ({ ...previous, [key]: value }));

  const buildQuery = () => {
    const query: Record<string, unknown> = {
      hours: Number(form.hours) || 24,
      limit: Number(form.limit) || 100,
      offset: 0,
    };
    if (form.q) query.q = form.q;
    if (form.host) query.host = form.host;
    if (form.user) query.user = form.user;
    if (form.sourceIp) query.source_ip = form.sourceIp;
    if (form.severities) query.severities = form.severities.split(',').map((item) => item.trim()).filter(Boolean);
    if (form.sourceTypes) query.source_types = form.sourceTypes.split(',').map((item) => item.trim()).filter(Boolean);
    if (form.technique) query.technique = form.technique;
    if (form.tag) query.tag = form.tag;
    if (form.outcome) query.outcome = form.outcome;
    return query;
  };

  const run = async (event?: FormEvent) => {
    event?.preventDefault();
    setRunning(true);
    setError(null);
    try {
      const response = await apiFetch<HuntResult>('/hunt', { method: 'POST', body: buildQuery() });
      setResult(response);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'فشل تنفيذ الاستعلام');
    } finally {
      setRunning(false);
    }
  };

  const save = async () => {
    if (!saveName.trim()) return;
    setMessage(null);
    try {
      await apiFetch('/hunts', {
        method: 'POST',
        body: { name: saveName, description: 'بحث محفوظ من واجهة التنقيب', query: buildQuery() },
      });
      setSaveName('');
      setMessage('حُفظ البحث.');
      await reloadHunts();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر حفظ البحث');
    }
  };

  const applyHunt = (hunt: SavedHunt) => {
    const query = hunt.query as Record<string, unknown>;
    const list = (value: unknown) => (Array.isArray(value) ? value.join(',') : '');
    setForm({
      q: String(query.q ?? ''),
      host: String(query.host ?? ''),
      user: String(query.user ?? ''),
      sourceIp: String(query.source_ip ?? ''),
      severities: list(query.severities),
      sourceTypes: list(query.source_types),
      technique: String(query.technique ?? ''),
      tag: String(query.tag ?? ''),
      outcome: String(query.outcome ?? ''),
      hours: String(query.hours ?? '24'),
      limit: String(query.limit ?? '100'),
    });
  };

  const deleteHunt = async (hunt: SavedHunt) => {
    try {
      await apiFetch(`/hunts/${hunt.id}`, { method: 'DELETE' });
      await reloadHunts();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر الحذف');
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">THREAT HUNTING</div>
          <h1>التنقيب</h1>
          <p>ابحث في الأحداث الموحّدة دون الحاجة لكتابة استعلامات قاعدة بيانات.</p>
        </div>
      </div>

      <div className="grid grid--3 hunt-layout">
        <section className="card hunt-form">
          <div className="card__head"><div><h2>استعلام جديد</h2><span>عدّل الحقول ثم نفّذ</span></div></div>
          <form className="form-grid" onSubmit={run}>
            <label className="field field--wide">
              <span>بحث نصي</span>
              <input value={form.q} onChange={(event) => set('q')(event.target.value)} placeholder="failed password, mimikatz…" />
            </label>
            <label className="field"><span>المضيف</span><input value={form.host} onChange={(event) => set('host')(event.target.value)} /></label>
            <label className="field"><span>المستخدم</span><input value={form.user} onChange={(event) => set('user')(event.target.value)} /></label>
            <label className="field"><span>IP المصدر</span><input value={form.sourceIp} onChange={(event) => set('sourceIp')(event.target.value)} /></label>
            <label className="field"><span>التقنية</span><input value={form.technique} onChange={(event) => set('technique')(event.target.value)} placeholder="T1110" /></label>
            <label className="field"><span>الخطورة</span><input value={form.severities} onChange={(event) => set('severities')(event.target.value)} placeholder="high,critical" /></label>
            <label className="field"><span>نوع المصدر</span><input value={form.sourceTypes} onChange={(event) => set('sourceTypes')(event.target.value)} placeholder="linux,windows" /></label>
            <label className="field"><span>الوسم</span><input value={form.tag} onChange={(event) => set('tag')(event.target.value)} placeholder="cti:match" /></label>
            <label className="field"><span>النتيجة</span><input value={form.outcome} onChange={(event) => set('outcome')(event.target.value)} placeholder="failure" /></label>
            <label className="field"><span>الفترة (ساعة)</span><input type="number" value={form.hours} onChange={(event) => set('hours')(event.target.value)} /></label>
            <label className="field"><span>الحد</span><input type="number" value={form.limit} onChange={(event) => set('limit')(event.target.value)} /></label>
            <div className="form-actions">
              <button type="submit" className="btn btn--primary" disabled={running}>{running ? 'جارٍ التنفيذ…' : 'تنفيذ الاستعلام'}</button>
            </div>
          </form>
          <div className="card__divider" />
          <div className="save-row">
            <input value={saveName} onChange={(event) => setSaveName(event.target.value)} placeholder="اسم البحث المحفوظ" />
            <button type="button" className="btn btn--ghost" disabled={!saveName.trim()} onClick={() => void save()}>حفظ</button>
          </div>
          {message ? <div className="alert alert--info">{message}</div> : null}
        </section>

        <section className="card hunt-results">
          <div className="card__head">
            <div><h2>النتائج</h2><span>{result ? `${formatNumber(result.total)} سجل · ${result.elapsed_ms}ms` : 'لم يُنفّذ استعلام'}</span></div>
          </div>
          {error ? <div className="alert alert--error">{error}</div> : null}
          {result === null ? <EmptyState title="ابدأ التنقيب" hint="اضبط المعايير ثم اضغط تنفيذ." /> : null}
          {result !== null && result.items.length === 0 ? <EmptyState title="لا نتائج" /> : null}
          {result !== null && result.items.length > 0 ? (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr><th>الوقت</th><th>المضيف</th><th>المستخدم</th><th>المصدر</th><th>الخطورة</th><th>الرسالة</th></tr>
                </thead>
                <tbody>
                  {result.items.map((event: EventItem) => (
                    <tr key={event.event_id}>
                      <td>{formatDate(event.timestamp)}</td>
                      <td>{event.host_name ?? '—'}</td>
                      <td>{event.user_name ?? '—'}</td>
                      <td><code>{event.source_ip ?? '—'}</code></td>
                      <td><SeverityBadge value={event.severity_label} /></td>
                      <td className="cell-text">{event.message ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>

        <section className="card">
          <div className="card__head"><div><h2>البحوث المحفوظة</h2><span>{hunts?.length ?? 0} بحث</span></div></div>
          {hunts && hunts.length > 0 ? (
            <div className="rank-list">
              {hunts.map((hunt) => (
                <div className="rank-list__item rank-list__item--link" key={hunt.id}>
                  <div>
                    <button type="button" className="link-button" onClick={() => applyHunt(hunt)}>{hunt.name}</button>
                    <small className="muted">{hunt.owner} · {relativeTime(hunt.created_at)}</small>
                  </div>
                  <button type="button" className="btn btn--ghost btn--small" onClick={() => void deleteHunt(hunt)}>حذف</button>
                </div>
              ))}
            </div>
          ) : <EmptyState title="لا بحوث محفوظة" />}
          {result ? (
            <>
              <div className="card__divider" />
              <div className="card__head"><div><h2>تجميعات</h2><span>على نفس النتائج</span></div></div>
              <div className="mini-stats mini-stats--vertical">
                <div><strong>{formatNumber(Object.values(result.aggregates.severity).reduce((sum, value) => sum + value, 0))}</strong><span>إجمالي الأحداث</span></div>
                <div><strong>{result.aggregates.top_hosts[0]?.value ?? '—'}</strong><span>أعلى مضيف</span></div>
                <div><strong>{result.aggregates.top_source_ips[0]?.value ?? '—'}</strong><span>أعلى مصدر</span></div>
              </div>
            </>
          ) : null}
        </section>
      </div>
    </div>
  );
}
