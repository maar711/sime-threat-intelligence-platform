import { FormEvent, useState } from 'react';

import EmptyState from '../components/EmptyState';
import Loading from '../components/Loading';
import StatCard from '../components/StatCard';
import { apiFetch, getStoredUser } from '../lib/api';
import { formatDate, formatNumber } from '../lib/format';
import { useApi } from '../lib/useApi';
import type { MLScoreResult, MLStatus } from '../types';

const samplePayload = `{
  "td": 80.51,
  "sp": 3389,
  "dp": 443,
  "pr": "TCP",
  "stos": 128,
  "ipkt": 10,
  "ibyt": 1785,
  "_in": 922,
  "out": 556,
  "sas": 2847,
  "das": 49877,
  "flags": ".AP.SF"
}`;

function percent(value: number | undefined): string {
  return `${((value ?? 0) * 100).toFixed(2)}%`;
}

export default function AiModelPage() {
  const { data, loading, error, reload } = useApi<MLStatus>('/ml/status');
  const user = getStoredUser();
  const isAdmin = user?.role === 'admin';
  const [payload, setPayload] = useState(samplePayload);
  const [result, setResult] = useState<MLScoreResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const score = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      const parsed = JSON.parse(payload);
      const response = await apiFetch<MLScoreResult>('/ml/score', {
        method: 'POST',
        body: { payload: parsed },
      });
      setResult(response);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر تقييم العينة');
    } finally {
      setBusy(false);
    }
  };

  const reloadModel = async () => {
    setBusy(true);
    setMessage(null);
    try {
      await apiFetch('/ml/reload', { method: 'POST' });
      setMessage('أُعيد تحميل النموذج من القرص.');
      await reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'تعذّر إعادة التحميل');
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) return <Loading />;
  if (error && !data) return <div className="alert alert--error">{error}</div>;
  if (!data) return <EmptyState title="لا بيانات للنموذج" />;

  const metrics = data.metrics;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="page-head__eyebrow">AI NETWORK ANOMALY MODEL</div>
          <h1>نموذج الذكاء الاصطناعي</h1>
          <p>نموذج حركة شبكة مدرَّب على ALLinONE، مع تنظيف تسريبات التسمية واختيار الخوارزمية الأفضل.</p>
        </div>
        <div className="page-head__actions">
          {isAdmin ? <button type="button" className="btn btn--ghost" disabled={busy} onClick={() => void reloadModel()}>إعادة تحميل النموذج</button> : null}
          <span className={`badge ${data.loaded ? 'is-contained' : 'is-critical'}`}>{data.loaded ? 'محمّل' : 'غير محمّل'}</span>
        </div>
      </div>

      {message ? <div className="alert alert--info">{message}</div> : null}
      {!data.loaded ? (
        <div className="alert alert--error">
          النموذج غير محمّل: {data.error ?? 'تحقق من وجود ملف النموذج'}
        </div>
      ) : null}

      <div className="stat-grid stat-grid--4">
        <StatCard label="الخوارزمية" value={data.model_name ?? data.model_type ?? '—'} tone="accent" />
        <StatCard label="F1-Score" value={percent(metrics?.f1_score)} tone="good" />
        <StatCard label="Recall" value={percent(metrics?.recall)} tone="good" />
        <StatCard label="FPR" value={percent(metrics?.fpr)} tone={metrics && metrics.fpr < 0.02 ? 'good' : 'warn'} />
        <StatCard label="Precision" value={percent(metrics?.precision)} tone="neutral" />
        <StatCard label="ROC AUC" value={(metrics?.roc_auc ?? 0).toFixed(4)} tone="accent" />
        <StatCard label="الميزات" value={data.feature_count ?? 0} hint={`${data.numeric_features?.length ?? 0} رقمية · ${data.categorical_features?.length ?? 0} فئوية`} tone="neutral" />
        <StatCard label="عتبة القرار" value={data.threshold ?? 0} tone="warn" />
      </div>

      <div className="grid grid--2">
        <section className="card">
          <div className="card__head">
            <div><h2>مقارنة الخوارزميات</h2><span>على مجموعة اختبار معزولة (25%)</span></div>
          </div>
          {data.comparison && data.comparison.length > 0 ? (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>الخوارزمية</th><th>F1</th><th>Recall</th><th>Precision</th><th>FPR</th><th>AUC</th><th>الزمن</th></tr></thead>
                <tbody>
                  {data.comparison.map((item) => (
                    <tr key={item.model}>
                      <td><strong>{item.model}</strong>{item.model === data.model_name ? <span className="badge is-contained" style={{ marginInlineStart: 8 }}>مختار</span> : null}</td>
                      <td>{percent(item.f1_score)}</td>
                      <td>{percent(item.recall)}</td>
                      <td>{percent(item.precision)}</td>
                      <td>{percent(item.fpr)}</td>
                      <td>{(item.roc_auc ?? 0).toFixed(4)}</td>
                      <td>{item.train_seconds ?? '—'}s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <EmptyState title="لا مقارنة محفوظة" />}
          <div className="muted small">العينات: {formatNumber(Number(data.sampling?.normal_sampled ?? 0))} طبيعي · {formatNumber(Number(data.sampling?.attack_sampled ?? 0))} هجوم · تدريب {formatDate(data.trained_at)}</div>
        </section>

        <section className="card">
          <div className="card__head">
            <div><h2>الميزات المستخدمة</h2><span>ميزات حركة الشبكة بعد استبعاد التسريبات</span></div>
          </div>
          <div className="chip-row">
            {(data.feature_names ?? []).map((feature) => <span className="chip" key={feature}>{feature}</span>)}
          </div>
          {data.top_features && data.top_features.length > 0 ? (
            <>
              <div className="card__divider" />
              <div className="card__head"><div><h2>أهم الميزات</h2><span>Feature importance</span></div></div>
              <div className="rank-list">
                {data.top_features.slice(0, 10).map((item) => (
                  <div className="rank-list__item" key={item.feature}><code>{item.feature}</code><strong>{item.importance}</strong></div>
                ))}
              </div>
            </>
          ) : null}
          {data.notes ? <div className="muted small">{data.notes.map((note) => <p key={note}>{note}</p>)}</div> : null}
        </section>
      </div>

      <div className="grid grid--2">
        <section className="card">
          <div className="card__head"><div><h2>اختبار عينة</h2><span>أرسل حقول التدفق إلى النموذج مباشرة</span></div></div>
          <form className="form-grid" onSubmit={score}>
            <label className="field field--wide">
              <span>الحمولة (JSON)</span>
              <textarea value={payload} onChange={(event) => setPayload(event.target.value)} rows={12} spellCheck={false} />
            </label>
            <div className="form-actions">
              <button type="submit" className="btn btn--primary" disabled={busy || !data.loaded}>تقييم العينة</button>
              <button type="button" className="btn btn--ghost" onClick={() => setPayload(samplePayload)}>استعادة المثال</button>
            </div>
          </form>
        </section>

        <section className="card">
          <div className="card__head"><div><h2>النتيجة</h2><span>احتمال الشذوذ والقرار</span></div></div>
          {!result ? <EmptyState title="لا نتيجة بعد" hint="عدّل الحمولة ثم اضغط تقييم." /> : (
            <>
              <div className="stat-grid stat-grid--3">
                <StatCard label="الاحتمال" value={result.score ?? '—'} tone={result.is_anomaly ? 'danger' : 'good'} />
                <StatCard label="القرار" value={result.label ?? result.status} tone={result.is_anomaly ? 'danger' : 'good'} />
                <StatCard label="التغطية" value={percent(result.coverage)} tone="accent" />
              </div>
              <dl className="kv">
                <div><dt>الحالة</dt><dd>{result.status}</dd></div>
                <div><dt>الخطورة</dt><dd>{result.severity ?? '—'}</dd></div>
                <div><dt>العتبة</dt><dd>{result.threshold ?? '—'}</dd></div>
                <div><dt>الميزات المستخدمة</dt><dd>{result.features_used ?? 0} / {result.feature_count ?? 0}</dd></div>
                <div><dt>النموذج</dt><dd>{result.model ?? '—'}</dd></div>
              </dl>
              {result.missing_features && result.missing_features.length > 0 ? (
                <div className="muted small">ميزات ناقصة: {result.missing_features.join(', ')}</div>
              ) : null}
              {result.error ? <div className="alert alert--error">{result.error}</div> : null}
            </>
          )}
        </section>
      </div>
    </div>
  );
}
