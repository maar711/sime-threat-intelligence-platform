import { FormEvent, useEffect, useState } from 'react';

import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import { apiFetch, getStoredUser } from '../lib/api';
import { formatDate, relativeTime } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { BatchItem, ConnectorState, Paginated } from '../types';

interface Editable {
  enabled: boolean;
  base_url: string;
  username: string;
  password: string;
  bearer_token: string;
  events_subscription_id: string;
  alerts_subscription_id: string;
}

const emptyForm: Editable = {
  enabled: false,
  base_url: '',
  username: '',
  password: '',
  bearer_token: '',
  events_subscription_id: '',
  alerts_subscription_id: '',
};

export default function ConnectorPage() {
  const user = getStoredUser();
  const isAdmin = user?.role === 'admin';
  const { data, loading, error, reload } = useApi<ConnectorState>('/connector');
  const { data: batches, reload: reloadBatches } = useApi<Paginated<BatchItem>>('/ingest/batches?limit=20');
  const [form, setForm] = useState<Editable>(emptyForm);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!data) return;
    setForm({
      enabled: data.enabled,
      base_url: data.base_url,
      username: data.username,
      password: '',
      bearer_token: '',
      events_subscription_id: data.events_subscription_id,
      alerts_subscription_id: data.alerts_subscription_id,
    });
  }, [data]);

  if (loading && !data) return <Loading />;
  if (error) return <div className="alert alert--error">{error}</div>;

  const save = async (event: FormEvent) => {
    event.preventDefault();
    if (!isAdmin) return;
    setBusy(true);
    setMessage(null);
    try {
      const payload: Record<string, unknown> = { ...form };
      if (!form.password) delete payload.password;
      if (!form.bearer_token) delete payload.bearer_token;
      await apiFetch('/connector', { method: 'PUT', body: payload });
      setMessage('حُفظ إعداد الموصّل.');
      await reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر الحفظ');
    } finally {
      setBusy(false);
    }
  };

  const test = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const result = await apiFetch<{ message: string; elapsed_ms?: number; http_status?: number }>('/connector/test', { method: 'POST' });
      setMessage(`${result.message}${result.http_status ? ` (HTTP ${result.http_status})` : ''}${result.elapsed_ms ? ` · ${result.elapsed_ms}ms` : ''}`);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'فشل فحص الاتصال');
    } finally {
      setBusy(false);
    }
  };

  const pull = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const result = await apiFetch<{ message: string; records?: number; events?: number; alerts?: number; error?: string }>('/connector/pull', { method: 'POST' });
      setMessage(`${result.message}: ${result.records ?? 0} سجل (${result.events ?? 0} حدث، ${result.alerts ?? 0} تنبيه)${result.error ? ` — ${result.error}` : ''}`);
      await Promise.all([reload(), reloadBatches()]);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'فشل السحب');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">PROJECT 1 INTEGRATION</div>
          <h1>الموصّل والتكامل</h1>
          <p>استقبال Webhook موقّع، أو سحب دوري بمؤشر مستقل وإقرار تلقائي.</p>
        </div>
        <div className="page-head__actions">
          <button type="button" className="btn btn--ghost" disabled={!isAdmin || busy} onClick={() => void test()}>فحص الاتصال</button>
          <button type="button" className="btn btn--primary" disabled={!isAdmin || busy} onClick={() => void pull()}>سحب الآن</button>
        </div>
      </div>

      {message ? <div className="alert alert--info">{message}</div> : null}
      {!isAdmin ? <div className="alert alert--warning">التعديل متاح للمسؤول فقط. يمكنك مراجعة الحالة والدفعات.</div> : null}

      <div className="grid grid--2">
        <section className="card">
          <div className="card__head"><div><h2>حالة الاتصال</h2><span>آخر نشاط للموصّل</span></div></div>
          <div className={`connector-hero ${data?.enabled ? 'is-on' : 'is-off'}`}>
            <div className="connector-hero__pulse" />
            <div>
              <strong>{data?.enabled ? 'السحب مُفعّل' : 'السحب معطّل'}</strong>
              <span>{data?.last_success_at ? `آخر نجاح ${relativeTime(data.last_success_at)}` : 'لم ينجح سحب بعد'}</span>
            </div>
            <span className="badge is-info">{data?.records_pulled ?? 0} سجل</span>
          </div>
          <dl className="kv">
            <div><dt>عنوان المشروع الأول</dt><dd><code>{data?.base_url || '—'}</code></dd></div>
            <div><dt>مستخدم السحب</dt><dd>{data?.username || '—'} {data?.has_password ? '· كلمة سر محفوظة' : ''} {data?.has_token ? '· رمز محفوظ' : ''}</dd></div>
            <div><dt>اشتراك الأحداث</dt><dd><code>{data?.events_subscription_id || '—'}</code></dd></div>
            <div><dt>اشتراك التنبيهات</dt><dd><code>{data?.alerts_subscription_id || '—'}</code></dd></div>
            <div><dt>مؤشر الأحداث</dt><dd><code>{data?.events_cursor ?? '—'}</code></dd></div>
            <div><dt>مؤشر التنبيهات</dt><dd><code>{data?.alerts_cursor ?? '—'}</code></dd></div>
            <div><dt>آخر محاولة</dt><dd>{formatDate(data?.last_pull_at)}</dd></div>
          </dl>
          {data?.last_error ? <div className="alert alert--error">{data.last_error}</div> : null}
        </section>

        <section className="card">
          <div className="card__head"><div><h2>إعداد الموصّل</h2><span>يُخزَّن في قاعدة البيانات</span></div></div>
          <form className="form-grid" onSubmit={save}>
            <label className="field field--switch field--wide">
              <span>تفعيل السحب الدوري</span>
              <input type="checkbox" checked={form.enabled} disabled={!isAdmin} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} />
            </label>
            <label className="field field--wide"><span>عنوان المشروع الأول</span><input value={form.base_url} disabled={!isAdmin} onChange={(event) => setForm({ ...form, base_url: event.target.value })} placeholder="http://host.docker.internal:8000" /></label>
            <label className="field"><span>اسم المستخدم</span><input value={form.username} disabled={!isAdmin} onChange={(event) => setForm({ ...form, username: event.target.value })} /></label>
            <label className="field"><span>كلمة السر (اختياري)</span><input type="password" value={form.password} disabled={!isAdmin} onChange={(event) => setForm({ ...form, password: event.target.value })} placeholder={data?.has_password ? 'محفوظة — اتركها فارغة' : ''} /></label>
            <label className="field field--wide"><span>رمز Bearer (بديل)</span><input value={form.bearer_token} disabled={!isAdmin} onChange={(event) => setForm({ ...form, bearer_token: event.target.value })} placeholder={data?.has_token ? 'محفوظ — اتركه فارغاً' : 'JWT من المشروع الأول'} /></label>
            <label className="field"><span>اشتراك الأحداث</span><input value={form.events_subscription_id} disabled={!isAdmin} onChange={(event) => setForm({ ...form, events_subscription_id: event.target.value })} /></label>
            <label className="field"><span>اشتراك التنبيهات</span><input value={form.alerts_subscription_id} disabled={!isAdmin} onChange={(event) => setForm({ ...form, alerts_subscription_id: event.target.value })} /></label>
            <div className="form-actions">
              <button type="submit" className="btn btn--primary" disabled={!isAdmin || busy}>حفظ الإعداد</button>
            </div>
          </form>
        </section>
      </div>

      <section className="card">
        <div className="card__head"><div><h2>إعداد Webhook في المشروع الأول</h2><span>القيم المطلوبة</span></div></div>
        <div className="code-block">
          <div><span>المسار</span><code>POST /api/v1/ingest/webhook</code></div>
          <div><span>العنوان من داخل Docker</span><code>http://host.docker.internal:8100/api/v1/ingest/webhook</code></div>
          <div><span>العنوان محلياً</span><code>http://127.0.0.1:8100/api/v1/ingest/webhook</code></div>
          <div><span>السرّ</span><code>P2_HANDOFF_SECRET = HANDOFF_WEBHOOK_SECRETS["project_2"]</code></div>
          <div><span>التوقيع</span><code>HMAC-SHA256(timestamp + "." + cursor + "." + body)</code></div>
        </div>
        <p className="muted small">
          أنشئ اشتراكين في المشروع الأول: واحد بمورد <code>events</code> وآخر بمورد <code>alerts</code>،
          وكلاهما إلى نفس المسار. راجع <code>docs/INTEGRATION.md</code>.
        </p>
      </section>

      <section className="card">
        <div className="card__head">
          <div><h2>سجل الدفعات</h2><span>آخر 20 دفعة مستلمة</span></div>
          <button type="button" className="btn btn--ghost btn--small" onClick={() => void reloadBatches()}>تحديث</button>
        </div>
        {batches && batches.items.length === 0 ? <EmptyState title="لا دفعات بعد" hint="أرسل دفعة تجريبية عبر scripts/test-handoff.ps1." /> : null}
        {batches && batches.items.length > 0 ? (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>الوقت</th><th>القناة</th><th>المورد</th><th>الحالة</th><th>التوقيع</th><th>سجلات</th><th>أحداث</th><th>تنبيهات</th><th>مكرر</th><th>أخطاء</th></tr></thead>
              <tbody>
                {batches.items.map((batch) => (
                  <tr key={batch.id}>
                    <td>{formatDate(batch.received_at)}</td>
                    <td>{batch.channel}</td>
                    <td>{batch.resource}</td>
                    <td><span className={`batch-status batch-status--${batch.status}`}>{batch.status}</span></td>
                    <td>{batch.signature_ok ? '✓' : '—'}</td>
                    <td>{batch.record_count}</td>
                    <td>{batch.event_count}</td>
                    <td>{batch.alert_count}</td>
                    <td>{batch.duplicate_count}</td>
                    <td>{batch.invalid_count}{batch.error ? <div className="table-sub">{batch.error}</div> : null}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
    </div>
  );
}
