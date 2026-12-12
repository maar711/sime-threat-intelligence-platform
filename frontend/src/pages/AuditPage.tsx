import { useState } from 'react';

import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import Pagination from '../components/Pagination';
import { formatDate } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { AuditItem, Paginated } from '../types';

export default function AuditPage() {
  const [action, setAction] = useState('');
  const [actor, setActor] = useState('');
  const [resourceType, setResourceType] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 50;
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (action) params.set('action', action);
  if (actor) params.set('actor', actor);
  if (resourceType) params.set('resource_type', resourceType);
  const { data, loading, error } = useApi<Paginated<AuditItem>>(`/audit?${params.toString()}`);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">AUDIT TRAIL</div>
          <h1>سجل التدقيق</h1>
          <p>كل عملية حسّاسة: الدخول، الحوادث، المؤشرات، والإعداد.</p>
        </div>
      </div>

      <section className="card filter-card">
        <div className="filters">
          <label className="field field--inline">
            <span>نوع العملية</span>
            <select value={action} onChange={(event) => { setAction(event.target.value); setOffset(0); }}>
              <option value="">الكل</option>
              <option value="login">دخول</option>
              <option value="login_failed">دخول فاشل</option>
              <option value="incident_update">تحديث حادث</option>
              <option value="incident_note">ملاحظة حادث</option>
              <option value="ioc_create">إضافة مؤشر</option>
              <option value="ioc_bulk_import">استيراد مؤشرات</option>
              <option value="connector_update">تحديث الموصّل</option>
              <option value="connector_pull">سحب</option>
              <option value="incident_create">إنشاء حادث</option>
              <option value="incident_link_events">ربط أحداث</option>
              <option value="ioc_reactivate">تفعيل مؤشر</option>
              <option value="ml_reload">إعادة تحميل نموذج ML</option>
            </select>
          </label>
          <label className="field field--inline">
            <span>الفاعل</span>
            <input value={actor} onChange={(event) => { setActor(event.target.value); setOffset(0); }} placeholder="admin" />
          </label>
          <label className="field field--inline">
            <span>نوع المورد</span>
            <select value={resourceType} onChange={(event) => { setResourceType(event.target.value); setOffset(0); }}>
              <option value="">الكل</option>
              <option value="incident">حادث</option>
              <option value="alert">تنبيه</option>
              <option value="ioc">مؤشر</option>
              <option value="user">مستخدم</option>
              <option value="connector">موصّل</option>
            </select>
          </label>
        </div>
      </section>

      {loading && !data ? <Loading /> : null}
      {error ? <div className="alert alert--error">{error}</div> : null}

      <section className="card">
        {data && data.items.length === 0 ? <EmptyState title="لا سجلات" /> : null}
        {data && data.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>الوقت</th><th>الفاعل</th><th>العملية</th><th>المورد</th><th>المعرّف</th><th>IP</th><th>التفاصيل</th></tr></thead>
                <tbody>
                  {data.items.map((item) => (
                    <tr key={item.id}>
                      <td>{formatDate(item.created_at)}</td>
                      <td>{item.actor}</td>
                      <td><code>{item.action}</code></td>
                      <td>{item.resource_type}</td>
                      <td><code>{item.resource_id ? item.resource_id.slice(0, 12) : '—'}</code></td>
                      <td><code>{item.ip_address ?? '—'}</code></td>
                      <td className="cell-text">{Object.keys(item.detail).length ? JSON.stringify(item.detail) : '—'}</td>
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
