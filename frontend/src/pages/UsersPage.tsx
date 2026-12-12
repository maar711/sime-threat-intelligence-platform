import { FormEvent, useState } from 'react';

import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import { apiFetch } from '../lib/api';
import { formatDate } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { User } from '../types';

const roles = ['admin', 'analyst', 'hunter', 'viewer'];

export default function UsersPage() {
  const { data, loading, error, reload } = useApi<User[]>('/users');
  const [form, setForm] = useState({ username: '', email: '', password: '', role: 'analyst' });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const create = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      await apiFetch('/users', { method: 'POST', body: form });
      setMessage('أُنشئ المستخدم.');
      setForm({ username: '', email: '', password: '', role: 'analyst' });
      await reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر إنشاء المستخدم');
    } finally {
      setBusy(false);
    }
  };

  const update = async (user: User, changes: { role?: string; is_active?: boolean }) => {
    setBusy(true);
    setMessage(null);
    try {
      await apiFetch(`/users/${user.id}`, { method: 'PATCH', body: changes });
      await reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر تحديث المستخدم');
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) return <Loading />;
  if (error) return <div className="alert alert--error">{error}</div>;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">GOVERNANCE · RBAC</div>
          <h1>المستخدمون</h1>
          <p>إدارة حسابات المنصة وأدوارها. لا يمكن إزالة آخر مسؤول أو تعطيل حسابك.</p>
        </div>
        <span className="badge is-info">{data?.length ?? 0} مستخدم</span>
      </div>

      {message ? <div className="alert alert--info">{message}</div> : null}

      <div className="grid grid--2">
        <section className="card">
          <div className="card__head"><div><h2>مستخدم جديد</h2><span>10+ أحرف مع كبيرة وصغيرة ورقم</span></div></div>
          <form className="form-grid" onSubmit={create}>
            <label className="field"><span>اسم المستخدم</span><input value={form.username} onChange={(event) => setForm({ ...form, username: event.target.value })} required /></label>
            <label className="field"><span>البريد</span><input type="email" value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} required /></label>
            <label className="field"><span>كلمة السر</span><input type="password" value={form.password} onChange={(event) => setForm({ ...form, password: event.target.value })} required minLength={10} /></label>
            <label className="field"><span>الدور</span>
              <select value={form.role} onChange={(event) => setForm({ ...form, role: event.target.value })}>
                {roles.map((role) => <option key={role} value={role}>{role}</option>)}
              </select>
            </label>
            <div className="form-actions">
              <button type="submit" className="btn btn--primary" disabled={busy}>إنشاء</button>
            </div>
          </form>
        </section>

        <section className="card">
          <div className="card__head"><div><h2>الأدوار</h2><span>ملخص الصلاحيات</span></div></div>
          <dl className="kv">
            <div><dt><code>admin</code></dt><dd>كل الوصول + الإعداد والمستخدمون والتدقيق</dd></div>
            <div><dt><code>analyst</code></dt><dd>قراءة + تحديث الحوادث والتنبيهات والمؤشرات</dd></div>
            <div><dt><code>hunter</code></dt><dd>قراءة + تنقيب وبحوث محفوظة</dd></div>
            <div><dt><code>viewer</code></dt><dd>قراءة فقط</dd></div>
          </dl>
        </section>
      </div>

      <section className="card">
        <div className="card__head"><div><h2>الحسابات</h2><span>آخر تسجيل دخول</span></div></div>
        {!data || data.length === 0 ? <EmptyState title="لا مستخدمين" /> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>المستخدم</th><th>البريد</th><th>الدور</th><th>الحالة</th><th>آخر دخول</th><th>أُنشئ</th></tr></thead>
              <tbody>
                {data.map((user) => (
                  <tr key={user.id}>
                    <td><strong>{user.username}</strong><div className="table-sub">{user.id.slice(0, 12)}…</div></td>
                    <td>{user.email}</td>
                    <td>
                      <select value={user.role} disabled={busy} onChange={(event) => void update(user, { role: event.target.value })}>
                        {roles.map((role) => <option key={role} value={role}>{role}</option>)}
                      </select>
                    </td>
                    <td>
                      <button
                        type="button"
                        className={`badge ${user.is_active ? 'is-contained' : 'is-closed'}`}
                        disabled={busy}
                        onClick={() => void update(user, { is_active: !user.is_active })}
                      >
                        {user.is_active ? 'نشط' : 'معطّل'}
                      </button>
                    </td>
                    <td>{formatDate(user.last_login_at)}</td>
                    <td>{formatDate(user.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
