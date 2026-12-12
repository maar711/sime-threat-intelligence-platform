import { useState } from 'react';

import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import Pagination from '../components/Pagination';
import { formatDate, formatNumber, relativeTime } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { BatchItem, Paginated } from '../types';

export default function IngestPage() {
  const [channel, setChannel] = useState('');
  const [status, setStatus] = useState('');
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const limit = 25;

  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (channel) params.set('channel', channel);
  if (status) params.set('status', status);

  const { data, loading, error } = useApi<Paginated<BatchItem>>(`/ingest/batches?${params.toString()}`);
  const { data: detail, loading: detailLoading } = useApi<BatchItem>(
    selected ? `/ingest/batches/${selected}` : null,
  );

  const reset = (setter: (value: string) => void) => (value: string) => {
    setter(value);
    setOffset(0);
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">INGEST LEDGER</div>
          <h1>سجل الاستقبال</h1>
          <p>كل دفعة webhook أو سحب: التوقيع، عدد السجلات، التكرار، والأخطاء.</p>
        </div>
        <span className="badge is-info">{formatNumber(data?.total ?? 0)} دفعة</span>
      </div>

      <section className="card filter-card">
        <div className="filters">
          <label className="field field--inline">
            <span>القناة</span>
            <select value={channel} onChange={(event) => reset(setChannel)(event.target.value)}>
              <option value="">الكل</option>
              <option value="webhook">Webhook</option>
              <option value="pull">سحب</option>
            </select>
          </label>
          <label className="field field--inline">
            <span>الحالة</span>
            <select value={status} onChange={(event) => reset(setStatus)(event.target.value)}>
              <option value="">الكل</option>
              <option value="processed">مكتملة</option>
              <option value="processed_with_errors">بها أخطاء</option>
              <option value="rejected">مرفوضة</option>
            </select>
          </label>
        </div>
      </section>

      {loading && !data ? <Loading /> : null}
      {error ? <div className="alert alert--error">{error}</div> : null}

      <div className={detail ? 'split-layout' : ''}>
        <section className="card">
          {data && data.items.length === 0 ? <EmptyState title="لا دفعات" hint="لم يستقبل النظام أي دفعة بعد." /> : null}
          {data && data.items.length > 0 ? (
            <>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>الوقت</th>
                      <th>القناة</th>
                      <th>المورد</th>
                      <th>الحالة</th>
                      <th>التوقيع</th>
                      <th>السجلات</th>
                      <th>تكرار</th>
                      <th>أخطاء</th>
                      <th>المصدر</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((batch) => (
                      <tr
                        key={batch.id}
                        className={selected === batch.id ? 'row--selected' : ''}
                        onClick={() => setSelected(batch.id)}
                      >
                        <td>{formatDate(batch.received_at)}<div className="table-sub">{relativeTime(batch.received_at)}</div></td>
                        <td>{batch.channel === 'webhook' ? 'Webhook' : 'سحب'}</td>
                        <td>{batch.resource}</td>
                        <td><span className={`batch-status batch-status--${batch.status}`}>{batch.status}</span></td>
                        <td>{batch.signature_ok ? 'صحيح' : 'مرفوض'}</td>
                        <td>{batch.record_count}</td>
                        <td>{batch.duplicate_count}</td>
                        <td>{batch.invalid_count}</td>
                        <td><code>{batch.remote_addr ?? '—'}</code></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} />
            </>
          ) : null}
        </section>

        {selected ? (
          <aside className="card detail-panel">
            <div className="card__head">
              <div><h2>تفاصيل الدفعة</h2><span><code>{selected}</code></span></div>
              <button type="button" className="btn btn--ghost" onClick={() => setSelected(null)}>إغلاق</button>
            </div>
            {detailLoading || !detail ? <Loading /> : (
              <dl className="kv">
                <div><dt>المعرّف</dt><dd><code>{detail.id}</code></dd></div>
                <div><dt>الاشتراك</dt><dd><code>{detail.subscription_id ?? '—'}</code></dd></div>
                <div><dt>القناة</dt><dd>{detail.channel}</dd></div>
                <div><dt>المورد</dt><dd>{detail.resource}</dd></div>
                <div><dt>الحالة</dt><dd>{detail.status}</dd></div>
                <div><dt>التوقيع</dt><dd>{detail.signature_ok ? 'صحيح' : 'مرفوض'}</dd></div>
                <div><dt>السجلات</dt><dd>{detail.record_count}</dd></div>
                <div><dt>أحداث / تنبيهات</dt><dd>{detail.event_count} / {detail.alert_count}</dd></div>
                <div><dt>تكرار</dt><dd>{detail.duplicate_count}</dd></div>
                <div><dt>غير صالح</dt><dd>{detail.invalid_count}</dd></div>
                <div><dt>المؤشر</dt><dd><code>{detail.cursor ?? '—'}</code></dd></div>
                <div><dt>المصدر</dt><dd><code>{detail.remote_addr ?? '—'}</code></dd></div>
                <div><dt>الوقت</dt><dd>{formatDate(detail.received_at)}</dd></div>
              </dl>
            )}
            {detail?.error ? <div className="alert alert--error">{detail.error}</div> : null}
          </aside>
        ) : null}
      </div>
    </div>
  );
}
