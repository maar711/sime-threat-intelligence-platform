import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { SeverityBadge, Tag } from '../components/Badge';
import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import Pagination from '../components/Pagination';
import { downloadNdjson } from '../lib/api';
import { formatDate, formatNumber } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { EventItem, Paginated } from '../types';

export default function EventsPage() {
  const [q, setQ] = useState('');
  const [severity, setSeverity] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [host, setHost] = useState('');
  const [user, setUser] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [hours, setHours] = useState('24');
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const [urlParams, setUrlParams] = useSearchParams();
  const limit = 25;

  useEffect(() => {
    const focus = urlParams.get('focus');
    if (focus) {
      setSelected(focus);
      setUrlParams({}, { replace: true });
    }
  }, [urlParams, setUrlParams]);

  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
    hours,
  });
  if (q) params.set('q', q);
  if (severity) params.set('severity', severity);
  if (sourceType) params.set('source_type', sourceType);
  if (host) params.set('host', host);
  if (user) params.set('user', user);
  if (sourceIp) params.set('source_ip', sourceIp);
  const query = params.toString();

  const { data, loading, error } = useApi<Paginated<EventItem>>(`/events?${query}`);
  const { data: detail } = useApi<EventItem>(selected ? `/events/${selected}` : null);

  const resetAnd = (setter: (value: string) => void) => (value: string) => {
    setter(value);
    setOffset(0);
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">EVENT EXPLORER</div>
          <h1>مستكشف الأحداث</h1>
          <p>كل حدث موحّد وصل من المشروع الأول، مع الإثراء والتصنيف.</p>
        </div>
        <div className="page-head__actions">
          <button
            type="button"
            className="btn btn--ghost"
            onClick={() => void downloadNdjson(`/events/export.ndjson?${query}`, 'events.ndjson')}
          >
            تصدير NDJSON
          </button>
          <span className="badge is-info">{formatNumber(data?.total ?? 0)} حدث</span>
        </div>
      </div>

      <section className="card filter-card">
        <div className="filters">
          <label className="field field--inline">
            <span>بحث</span>
            <input value={q} onChange={(event) => resetAnd(setQ)(event.target.value)} placeholder="رسالة، قاعدة، مضيف…" />
          </label>
          <label className="field field--inline">
            <span>الخطورة</span>
            <select value={severity} onChange={(event) => resetAnd(setSeverity)(event.target.value)}>
              <option value="">الكل</option>
              <option value="critical">حرج</option>
              <option value="high">عالي</option>
              <option value="medium">متوسط</option>
              <option value="low">منخفض</option>
              <option value="info">معلومة</option>
            </select>
          </label>
          <label className="field field--inline">
            <span>نوع المصدر</span>
            <select value={sourceType} onChange={(event) => resetAnd(setSourceType)(event.target.value)}>
              <option value="">الكل</option>
              <option value="windows">Windows</option>
              <option value="linux">Linux</option>
              <option value="network_device">شبكة</option>
              <option value="firewall">جدار حماية</option>
              <option value="web_server">خادم ويب</option>
              <option value="application">تطبيق</option>
              <option value="dns">DNS</option>
              <option value="dhcp">DHCP</option>
              <option value="vpn">VPN</option>
            </select>
          </label>
          <label className="field field--inline">
            <span>المضيف</span>
            <input value={host} onChange={(event) => resetAnd(setHost)(event.target.value)} placeholder="web-01" />
          </label>
          <label className="field field--inline">
            <span>المستخدم</span>
            <input value={user} onChange={(event) => resetAnd(setUser)(event.target.value)} placeholder="admin" />
          </label>
          <label className="field field--inline">
            <span>IP المصدر</span>
            <input value={sourceIp} onChange={(event) => resetAnd(setSourceIp)(event.target.value)} placeholder="203.0.113.66" />
          </label>
          <label className="field field--inline">
            <span>الفترة</span>
            <select value={hours} onChange={(event) => resetAnd(setHours)(event.target.value)}>
              <option value="1">ساعة</option>
              <option value="6">6 ساعات</option>
              <option value="24">24 ساعة</option>
              <option value="72">3 أيام</option>
              <option value="168">7 أيام</option>
              <option value="720">30 يوم</option>
            </select>
          </label>
        </div>
      </section>

      {loading && !data ? <Loading /> : null}
      {error ? <div className="alert alert--error">{error}</div> : null}

      <div className={detail ? 'split-layout' : ''}>
        <section className="card">
          {data && data.items.length === 0 ? <EmptyState title="لا أحداث مطابقة" hint="جرّب توسيع الفترة أو مسح الفلاتر." /> : null}
          {data && data.items.length > 0 ? (
            <>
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
                      <th>المصدر IP</th>
                      <th>ATT&amp;CK</th>
                      <th>الوسوم</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((event) => (
                      <tr
                        key={event.event_id}
                        className={selected === event.event_id ? 'row--selected' : ''}
                        onClick={() => setSelected(event.event_id)}
                      >
                        <td>{formatDate(event.timestamp)}</td>
                        <td>{event.source_type}</td>
                        <td><SeverityBadge value={event.severity_label} /></td>
                        <td><code>{event.rule_id ?? '—'}</code></td>
                        <td>{event.host_name ?? '—'}</td>
                        <td>{event.user_name ?? '—'}</td>
                        <td><code>{event.source_ip ?? '—'}</code></td>
                        <td>
                          <div className="chip-row">
                            {event.mitre_ids.slice(0, 2).map((item) => <span className="chip" key={item}>{item}</span>)}
                          </div>
                        </td>
                        <td>
                          <div className="chip-row">
                            {event.tags.slice(0, 2).map((item) => <Tag key={item} tone={item.startsWith('cti') ? 'danger' : 'muted'}>{item}</Tag>)}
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

        {detail ? (
          <aside className="card detail-panel">
            <div className="card__head">
              <div><h2>تفاصيل الحدث</h2><span><code>{detail.event_id}</code></span></div>
              <button type="button" className="btn btn--ghost" onClick={() => setSelected(null)}>إغلاق</button>
            </div>
            <dl className="kv">
              <div><dt>الوقت</dt><dd>{formatDate(detail.timestamp)}</dd></div>
              <div><dt>الخطورة</dt><dd><SeverityBadge value={detail.severity_label} /> ({detail.risk_score})</dd></div>
              <div><dt>المضيف</dt><dd>{detail.host_name ?? '—'}</dd></div>
              <div><dt>المستخدم</dt><dd>{detail.user_name ?? '—'}</dd></div>
              <div><dt>المصدر</dt><dd><code>{detail.source_ip ?? '—'}</code>{detail.destination_ip ? ` → ${detail.destination_ip}` : ''}</dd></div>
              <div><dt>المنفذ</dt><dd>{detail.destination_port ?? '—'}</dd></div>
              <div><dt>القاعدة</dt><dd>{detail.rule_name ?? '—'} <code>{detail.rule_id ?? ''}</code></dd></div>
              <div><dt>الفعل</dt><dd><code>{detail.action ?? '—'}</code></dd></div>
              <div><dt>النتيجة</dt><dd>{detail.outcome ?? '—'}</dd></div>
              <div><dt>درجة الشذوذ</dt><dd>{detail.anomaly_score || 0}</dd></div>
            </dl>
            {detail.ioc_matches.length > 0 ? (
              <div className="alert alert--error">
                مطابقة CTI: {detail.ioc_matches.map((match) => `${match.ioc_type}:${match.value}`).join(' · ')}
              </div>
            ) : null}
            {detail.related_incidents && detail.related_incidents.length > 0 ? (
              <div className="detail-panel__section">
                <h3>حوادث مرتبطة</h3>
                {detail.related_incidents.map((incident) => (
                  <Link className="detail-panel__link" key={incident.id} to={`/incidents/${incident.id}`}>{incident.title}</Link>
                ))}
              </div>
            ) : null}
            <div className="detail-panel__section">
              <h3>الحمولة</h3>
              <pre className="json-view">{JSON.stringify(detail.payload, null, 2)}</pre>
            </div>
          </aside>
        ) : null}
      </div>
    </div>
  );
}
