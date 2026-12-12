import { FormEvent, useState } from 'react';

import { SeverityBadge, Tag } from '../components/Badge';
import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import Pagination from '../components/Pagination';
import StatCard from '../components/StatCard';
import { apiFetch, getStoredUser, uploadFile } from '../lib/api';
import { formatDate, formatNumber } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { IOCItem, IocMatch, Paginated } from '../types';

interface CtiStats {
  total: number;
  active: number;
  matches: number;
  by_type: Record<string, number>;
  sources: { value: string; count: number }[];
}

const iocTypes = ['ip', 'domain', 'url', 'sha256', 'md5', 'email'];

export default function CtiPage() {
  const role = getStoredUser()?.role;
  const canWrite = role === 'admin' || role === 'analyst';
  const [tab, setTab] = useState<'iocs' | 'matches'>('iocs');
  const [iocType, setIocType] = useState('');
  const [q, setQ] = useState('');
  const [active, setActive] = useState('');
  const [offset, setOffset] = useState(0);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({
    ioc_type: 'ip',
    value: '',
    source: 'manual',
    confidence: '80',
    severity: 'high',
    tags: '',
    description: '',
  });

  const limit = 25;
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (iocType) params.set('ioc_type', iocType);
  if (q) params.set('q', q);
  if (active) params.set('active', active);

  const { data: stats, reload: reloadStats } = useApi<CtiStats>('/cti/stats');
  const { data, loading, error, reload } = useApi<Paginated<IOCItem>>(`/cti/iocs?${params.toString()}`);
  const { data: matches, loading: matchesLoading } = useApi<Paginated<IocMatch>>(tab === 'matches' ? '/cti/matches?limit=50' : null);

  const reset = (setter: (value: string) => void) => (value: string) => {
    setter(value);
    setOffset(0);
  };

  const addIoc = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      await apiFetch('/cti/iocs', {
        method: 'POST',
        body: {
          ioc_type: form.ioc_type,
          value: form.value,
          source: form.source || 'manual',
          confidence: Number(form.confidence) || 70,
          severity: form.severity,
          tags: form.tags.split(',').map((item) => item.trim()).filter(Boolean),
          description: form.description || null,
        },
      });
      setMessage('تم حفظ المؤشر وتفعيله.');
      setForm((previous) => ({ ...previous, value: '', description: '' }));
      await Promise.all([reload(), reloadStats()]);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر حفظ المؤشر');
    } finally {
      setBusy(false);
    }
  };

  const importCsv = async (file: File | null) => {
    if (!file) return;
    setBusy(true);
    setMessage(null);
    try {
      const result = await uploadFile<{ inserted: number; updated: number; rejected: number }>('/cti/import/csv', file);
      setMessage(`استيراد CSV: ${result.inserted} جديد، ${result.updated} محدّث، ${result.rejected} مرفوض.`);
      await Promise.all([reload(), reloadStats()]);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر استيراد الملف');
    } finally {
      setBusy(false);
    }
  };

  const importJson = async (file: File | null) => {
    if (!file) return;
    setBusy(true);
    setMessage(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const result = await apiFetch<{ inserted: number; updated: number; rejected: number }>(
        '/cti/import/json',
        { method: 'POST', body: parsed },
      );
      setMessage(`استيراد JSON: ${result.inserted} جديد، ${result.updated} محدّث، ${result.rejected} مرفوض.`);
      await Promise.all([reload(), reloadStats()]);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر استيراد ملف JSON');
    } finally {
      setBusy(false);
    }
  };

  const deactivate = async (ioc: IOCItem) => {
    setBusy(true);
    try {
      await apiFetch(`/cti/iocs/${ioc.id}`, { method: 'DELETE' });
      await Promise.all([reload(), reloadStats()]);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر تعطيل المؤشر');
    } finally {
      setBusy(false);
    }
  };

  const reactivate = async (ioc: IOCItem) => {
    setBusy(true);
    try {
      await apiFetch(`/cti/iocs/${ioc.id}/reactivate`, { method: 'POST' });
      await Promise.all([reload(), reloadStats()]);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر تفعيل المؤشر');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">CYBER THREAT INTELLIGENCE</div>
          <h1>استخبارات التهديد</h1>
          <p>مخزن مؤشرات قابل للاستيراد والتصدير، ومطابقة تلقائية عند الاستقبال.</p>
        </div>
      </div>

      <div className="stat-grid stat-grid--4">
        <StatCard label="إجمالي المؤشرات" value={stats?.total ?? 0} tone="neutral" />
        <StatCard label="مؤشرات نشطة" value={stats?.active ?? 0} tone="good" />
        <StatCard label="مطابقات الأحداث" value={stats?.matches ?? 0} tone="danger" />
        <StatCard label="أنواع المؤشرات" value={Object.keys(stats?.by_type ?? {}).length} tone="accent" />
      </div>

      {message ? <div className="alert alert--info">{message}</div> : null}

      <div className="grid grid--2">
        <section className="card">
          {canWrite ? (<>
          <div className="card__head"><div><h2>إضافة مؤشر</h2><span>يدوي أو عبر CSV/JSON</span></div></div>
          <form className="form-grid" onSubmit={addIoc}>
            <label className="field">
              <span>النوع</span>
              <select value={form.ioc_type} onChange={(event) => setForm({ ...form, ioc_type: event.target.value })}>
                {iocTypes.map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
            </label>
            <label className="field">
              <span>القيمة</span>
              <input value={form.value} onChange={(event) => setForm({ ...form, value: event.target.value })} required placeholder="203.0.113.66" />
            </label>
            <label className="field">
              <span>المصدر</span>
              <input value={form.source} onChange={(event) => setForm({ ...form, source: event.target.value })} />
            </label>
            <label className="field">
              <span>الثقة</span>
              <input type="number" min={0} max={100} value={form.confidence} onChange={(event) => setForm({ ...form, confidence: event.target.value })} />
            </label>
            <label className="field">
              <span>الخطورة</span>
              <select value={form.severity} onChange={(event) => setForm({ ...form, severity: event.target.value })}>
                <option value="critical">حرج</option>
                <option value="high">عالي</option>
                <option value="medium">متوسط</option>
                <option value="low">منخفض</option>
              </select>
            </label>
            <label className="field">
              <span>الوسوم (فاصلة)</span>
              <input value={form.tags} onChange={(event) => setForm({ ...form, tags: event.target.value })} placeholder="c2, sample" />
            </label>
            <label className="field field--wide">
              <span>الوصف</span>
              <input value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} placeholder="مصدر المؤشر أو سياقه" />
            </label>
            <div className="form-actions">
              <button type="submit" className="btn btn--primary" disabled={busy || !form.value.trim()}>حفظ المؤشر</button>
              <label className="btn btn--ghost btn--file">
                استيراد CSV
                <input type="file" accept=".csv,text/csv" onChange={(event) => void importCsv(event.target.files?.[0] ?? null)} />
              </label>
              <label className="btn btn--ghost btn--file">
                استيراد JSON
                <input type="file" accept=".json,application/json" onChange={(event) => void importJson(event.target.files?.[0] ?? null)} />
              </label>
            </div>
          </form>
          </>) : <div className="alert alert--info">إضافة المؤشرات واستيرادها متاحة لأدوار admin وanalyst.</div>}
        </section>

        <section className="card">
          <div className="card__head"><div><h2>ملخص المصادر</h2><span>حسب مصدر التغذية</span></div></div>
          {stats && stats.sources.length > 0 ? (
            <div className="rank-list">
              {stats.sources.map((source) => (
                <div className="rank-list__item" key={source.value}>
                  <span>{source.value}</span>
                  <strong>{source.count}</strong>
                </div>
              ))}
            </div>
          ) : <EmptyState title="لا مصادر بعد" />}
          <div className="type-pills">
            {Object.entries(stats?.by_type ?? {}).map(([type, count]) => (
              <span className="source-pill" key={type}>{type} <strong>{count}</strong></span>
            ))}
          </div>
        </section>
      </div>

      <div className="tabs">
        <button type="button" className={`tab ${tab === 'iocs' ? 'is-active' : ''}`} onClick={() => setTab('iocs')}>المؤشرات</button>
        <button type="button" className={`tab ${tab === 'matches' ? 'is-active' : ''}`} onClick={() => setTab('matches')}>المطابقات</button>
      </div>

      {tab === 'iocs' ? (
        <section className="card">
          <div className="filters">
            <label className="field field--inline">
              <span>بحث</span>
              <input value={q} onChange={(event) => reset(setQ)(event.target.value)} placeholder="قيمة المؤشر…" />
            </label>
            <label className="field field--inline">
              <span>النوع</span>
              <select value={iocType} onChange={(event) => reset(setIocType)(event.target.value)}>
                <option value="">الكل</option>
                {iocTypes.map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
            </label>
            <label className="field field--inline">
              <span>الحالة</span>
              <select value={active} onChange={(event) => reset(setActive)(event.target.value)}>
                <option value="">الكل</option>
                <option value="true">نشط</option>
                <option value="false">معطّل</option>
              </select>
            </label>
          </div>
          {loading && !data ? <Loading /> : null}
          {error ? <div className="alert alert--error">{error}</div> : null}
          {data && data.items.length === 0 ? <EmptyState title="لا مؤشرات" /> : null}
          {data && data.items.length > 0 ? (
            <>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>القيمة</th>
                      <th>النوع</th>
                      <th>الخطورة</th>
                      <th>الثقة</th>
                      <th>المصدر</th>
                      <th>الوسوم</th>
                      <th>آخر ظهور</th>
                      <th>الحالة</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((ioc) => (
                      <tr key={ioc.id}>
                        <td><code className="break">{ioc.value}</code></td>
                        <td><span className="chip">{ioc.ioc_type}</span></td>
                        <td><SeverityBadge value={ioc.severity} /></td>
                        <td>{ioc.confidence}%</td>
                        <td>{ioc.source}</td>
                        <td><div className="chip-row">{ioc.tags.slice(0, 3).map((tag) => <Tag key={tag} tone="muted">{tag}</Tag>)}</div></td>
                        <td>{formatDate(ioc.last_seen)}</td>
                        <td>{ioc.is_active ? <span className="badge is-contained">نشط</span> : <span className="badge is-closed">معطّل</span>}</td>
                        <td>
                          {canWrite ? (ioc.is_active ? (
                            <button type="button" className="btn btn--ghost btn--small" disabled={busy} onClick={() => void deactivate(ioc)}>تعطيل</button>
                          ) : (
                            <button type="button" className="btn btn--ghost btn--small" disabled={busy} onClick={() => void reactivate(ioc)}>تفعيل</button>
                          )) : null}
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
      ) : (
        <section className="card">
          {matchesLoading ? <Loading /> : null}
          {matches && matches.items.length === 0 ? <EmptyState title="لا مطابقات بعد" hint="ستظهر عندما يطابق حدثٌ مؤشراً نشطاً." /> : null}
          {matches && matches.items.length > 0 ? (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>المؤشر</th>
                    <th>النوع</th>
                    <th>الحقل</th>
                    <th>الحدث</th>
                    <th>الخطورة</th>
                    <th>الثقة</th>
                    <th>الوقت</th>
                  </tr>
                </thead>
                <tbody>
                  {matches.items.map((match) => (
                    <tr key={match.id}>
                      <td><code className="break">{match.matched_value}</code></td>
                      <td><span className="chip">{match.ioc_type}</span></td>
                      <td><code>{match.matched_field}</code></td>
                      <td><code>{(match.event_id ?? '').slice(0, 12)}…</code></td>
                      <td><SeverityBadge value={match.severity} /></td>
                      <td>{match.confidence}%</td>
                      <td>{formatDate(match.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
          <div className="muted small">إجمالي المطابقات: {formatNumber(matches?.total ?? stats?.matches ?? 0)}</div>
        </section>
      )}
    </div>
  );
}
