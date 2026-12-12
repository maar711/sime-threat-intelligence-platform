import { Link } from 'react-router-dom';

import { SeverityBadge, StatusBadge } from '../components/Badge';
import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import StatCard from '../components/StatCard';
import TimelineChart from '../components/TimelineChart';
import { formatDate, formatNumber, relativeTime, sourceLabel } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { DashboardData } from '../types';

export default function DashboardPage() {
  const { data, loading, error, reload } = useApi<DashboardData>('/dashboard/overview', 30000);

  if (loading && !data) return <Loading />;
  if (error && !data) return <div className="alert alert--error">{error}</div>;
  if (!data) return <EmptyState title="لا توجد بيانات بعد" hint="ابدأ باستقبال دفعة من المشروع الأول." />;

  const openBySeverity = data.severity_distribution;
  const severityTotal = Object.values(openBySeverity).reduce((sum, value) => sum + value, 0) || 1;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">THREAT OPERATIONS</div>
          <h1>لوحة القيادة</h1>
          <p>نظرة موحّدة على التدفّق، الحوادث المفتوحة، والتغطية الهجومية.</p>
        </div>
        <div className="page-head__actions">
          <span className="muted">آخر تحديث {relativeTime(data.generated_at)}</span>
          <button type="button" className="btn btn--ghost" onClick={() => void reload()}>تحديث</button>
        </div>
      </div>

      <div className="stat-grid">
        <StatCard label="الأحداث (24 ساعة)" value={data.kpis.events_24h} hint={`${formatNumber(data.kpis.events_total)} إجمالاً`} tone="accent" />
        <StatCard label="حوادث مفتوحة" value={data.kpis.incidents_open} hint={`${formatNumber(data.kpis.critical_open)} حرجة`} tone="danger" />
        <StatCard label="تنبيهات أولية" value={data.kpis.alerts_total} hint={`${formatNumber(data.kpis.alerts_24h)} خلال اليوم`} tone="warn" />
        <StatCard label="مطابقات IOC" value={data.kpis.ioc_matches} hint="من مخزن CTI" tone="danger" />
        <StatCard label="شذوذ (24 ساعة)" value={data.kpis.anomalies_24h} hint={`${formatNumber(data.kpis.ml_anomalies_24h)} من نموذج ML`} tone="warn" />
        <StatCard label="تغطية MITRE" value={`${data.kpis.mitre_coverage_percent}%`} hint={`${data.mitre_summary.covered_techniques} من ${data.mitre_summary.techniques} تقنية`} tone="good" />
        <StatCard label="دفعات التسليم" value={data.kpis.batches_24h} hint="خلال 24 ساعة" tone="neutral" />
        <StatCard label="معدل الأحداث" value={`${data.kpis.eps}`} hint="حدث/ثانية تقريباً" tone="neutral" />
      </div>

      <div className="grid grid--2">
        <section className="card">
          <div className="card__head">
            <div>
              <h2>التدفّق الزمني</h2>
              <span>الأحداث والحوادث خلال 24 ساعة</span>
            </div>
          </div>
          <TimelineChart data={data.timeline} />
          <div className="mini-stats">
            <div><strong>{formatNumber(data.kpis.events_per_hour)}</strong><span>حدث آخر ساعة</span></div>
            <div><strong>{formatNumber(data.kpis.incidents_total)}</strong><span>حادث إجمالاً</span></div>
            <div><strong>{data.kpis.batches_24h}</strong><span>دفعة مستلمة</span></div>
          </div>
        </section>

        <section className="card">
          <div className="card__head">
            <div>
              <h2>توزيع الحوادث المفتوحة</h2>
              <span>حسب الخطورة والمصدر</span>
            </div>
          </div>
          <div className="distribution">
            {Object.entries(openBySeverity).length === 0 ? (
              <EmptyState title="لا حوادث مفتوحة" />
            ) : (
              Object.entries(openBySeverity).map(([severity, count]) => (
                <div className="distribution__row" key={severity}>
                  <div className="distribution__label">
                    <SeverityBadge value={severity} />
                    <span>{formatNumber(count)}</span>
                  </div>
                  <div className="distribution__track">
                    <i style={{ width: `${(count / severityTotal) * 100}%` }} className={`sev-fill sev-${severity}`} />
                  </div>
                </div>
              ))
            )}
          </div>
          <div className="source-pills">
            {Object.entries(data.source_distribution).map(([source, count]) => (
              <span key={source} className="source-pill">
                {sourceLabel(source)} <strong>{count}</strong>
              </span>
            ))}
          </div>
        </section>
      </div>

      <div className="grid grid--3">
        <section className="card">
          <div className="card__head">
            <div><h2>أعلى تقنيات ATT&amp;CK</h2><span>مرتبطة بالحوادث</span></div>
            <Link className="link" to="/mitre">المصفوفة</Link>
          </div>
          {data.top_techniques.length === 0 ? <EmptyState title="لا تصنيفات بعد" /> : (
            <div className="rank-list">
              {data.top_techniques.map((technique) => (
                <div className="rank-list__item" key={technique.id}>
                  <div>
                    <code>{technique.id}</code>
                    <span>{technique.name}</span>
                  </div>
                  <strong>{technique.count}</strong>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="card">
          <div className="card__head">
            <div><h2>أعلى المصادر</h2><span>عناوين IP خلال 24 ساعة</span></div>
            <Link className="link" to="/events">الأحداث</Link>
          </div>
          {data.top_source_ips.length === 0 ? <EmptyState title="لا بيانات" /> : (
            <div className="rank-list">
              {data.top_source_ips.map((item) => (
                <div className="rank-list__item" key={item.value}>
                  <code>{item.value}</code>
                  <strong>{item.count}</strong>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="card">
          <div className="card__head">
            <div><h2>أعلى المضيفين</h2><span>حجم الأحداث</span></div>
            <Link className="link" to="/hunt">تنقيب</Link>
          </div>
          {data.top_hosts.length === 0 ? <EmptyState title="لا بيانات" /> : (
            <div className="rank-list">
              {data.top_hosts.map((item) => (
                <div className="rank-list__item" key={item.value}>
                  <span>{item.value}</span>
                  <strong>{item.count}</strong>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="card">
        <div className="card__head">
          <div><h2>أحدث الحوادث</h2><span>مرتبة حسب آخر نشاط</span></div>
          <Link className="link" to="/incidents">كل الحوادث</Link>
        </div>
        {data.recent_incidents.length === 0 ? <EmptyState title="لم يُنشأ أي حادث بعد" hint="ستظهر الحوادث بعد ارتباط الأحداث أو مطابقة IOC." /> : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>الحادث</th>
                  <th>الخطورة</th>
                  <th>الحالة</th>
                  <th>المصدر</th>
                  <th>الكيان</th>
                  <th>أحداث</th>
                  <th>آخر نشاط</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_incidents.map((incident) => (
                  <tr key={incident.id}>
                    <td><Link className="table-link" to={`/incidents/${incident.id}`}>{incident.title}</Link></td>
                    <td><SeverityBadge value={incident.severity} /></td>
                    <td><StatusBadge value={incident.status} /></td>
                    <td>{sourceLabel(incident.source)}</td>
                    <td><code>{incident.entity_value ?? '—'}</code></td>
                    <td>{incident.event_count}</td>
                    <td>{formatDate(incident.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="grid grid--2">
        <section className="card">
          <div className="card__head">
            <div><h2>آخر الدفعات</h2><span>سجل الاستقبال الموقّع</span></div>
            <Link className="link" to="/connector">التكامل</Link>
          </div>
          {data.recent_batches.length === 0 ? <EmptyState title="لا دفعات" /> : (
            <div className="rank-list">
              {data.recent_batches.map((batch) => (
                <div className="rank-list__item" key={batch.id}>
                  <div>
                    <span>{batch.channel === 'webhook' ? 'Webhook' : 'سحب'} · {batch.resource}</span>
                    <small className="muted">{relativeTime(batch.received_at)} · {batch.record_count} سجل</small>
                  </div>
                  <span className={`batch-status batch-status--${batch.status}`}>{batch.status === 'processed' ? 'مكتمل' : batch.status}</span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="card">
          <div className="card__head">
            <div><h2>حالة الموصّل</h2><span>اتصال المشروع الأول</span></div>
            <Link className="link" to="/connector">إدارة</Link>
          </div>
          <div className="connector-summary">
            <div className={`connector-summary__dot ${data.connector.enabled ? 'is-on' : 'is-off'}`} />
            <div>
              <strong>{data.connector.enabled ? 'السحب مُفعّل' : 'وضع الاستقبال فقط'}</strong>
              <span>{data.connector.last_success_at ? `آخر سحب ${relativeTime(data.connector.last_success_at)}` : 'لم يُسحب أي سجل بعد'}</span>
            </div>
          </div>
          <dl className="kv">
            <div><dt>عنوان المشروع الأول</dt><dd><code>{data.connector.base_url || '—'}</code></dd></div>
            <div><dt>مؤشر الأحداث</dt><dd><code>{data.connector.events_cursor ?? '—'}</code></dd></div>
            <div><dt>مؤشر التنبيهات</dt><dd><code>{data.connector.alerts_cursor ?? '—'}</code></dd></div>
            <div><dt>سجلات مسحوبة</dt><dd>{formatNumber(data.connector.records_pulled)}</dd></div>
          </dl>
          {data.connector.last_error ? <div className="alert alert--error">{data.connector.last_error}</div> : null}
        </section>
      </div>

      <div className="severity-note">
        التوزيع أعلاه يعرض الحوادث المفتوحة فقط، ولا يشمل الحوادث المغلقة أو الإيجابيات الكاذبة.
      </div>
    </div>
  );
}
