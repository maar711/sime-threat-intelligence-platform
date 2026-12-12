import { FormEvent, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';

import { apiFetch, getToken, setSession } from '../lib/api';
import type { User } from '../types';

interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  user: User;
}

export default function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation() as { state?: { from?: string } };
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (getToken()) {
    return <Navigate to="/" replace />;
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const response = await apiFetch<LoginResponse>('/auth/login', {
        method: 'POST',
        body: { username, password },
      });
      setSession(response.access_token, response.user);
      navigate(location.state?.from ?? '/', { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'فشل تسجيل الدخول');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-page__panel">
        <div className="login-brand">
          <div className="login-brand__mark">S</div>
          <span>SIME · مشروع بيئة SOC المعيارية</span>
        </div>
        <h1>منصة كشف التهديدات<br />والاستخبارات السيبرانية</h1>
        <p>
          المشروع الثاني: يستهلك الأحداث الموحّدة والتنبيهات الأولية من المشروع الأول،
          يربطها زمنياً، يُثريها بمؤشرات CTI، يكشف الشذوذ، ويصنّف كل ذلك على MITRE ATT&amp;CK.
        </p>
        <ul className="login-features">
          <li><span>01</span> استقبال موقّع HMAC-SHA256</li>
          <li><span>02</span> محرك ارتباط زمني وقواعد كشف متقدمة</li>
          <li><span>03</span> مطابقة IOC وتصنيف ATT&amp;CK تلقائي</li>
          <li><span>04</span> خط أساس إحصائي لكشف الشذوذ</li>
        </ul>
        <div className="login-meta">
          <span>Project 2 of 3</span>
          <span>Events + Alerts consumer</span>
        </div>
      </div>

      <div className="login-page__form-wrap">
        <form className="login-card" onSubmit={submit}>
          <div className="login-card__eyebrow">SECURE ACCESS</div>
          <h2>تسجيل الدخول</h2>
          <p>استخدم حسابك في منصة كشف التهديدات.</p>

          <label className="field">
            <span>اسم المستخدم</span>
            <input
              autoFocus
              autoComplete="off"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              placeholder="admin"
              required
            />
          </label>
          <label className="field">
            <span>كلمة السر</span>
            <input
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="••••••••"
              required
            />
          </label>
          {error ? <div className="alert alert--error">{error}</div> : null}
          <button type="submit" className="btn btn--primary btn--block" disabled={loading}>
            {loading ? 'جارٍ التحقق…' : 'دخول إلى المنصة'}
          </button>
          <div className="login-card__hint">
            الحساب الأول يُنشأ من <code>P2_ADMIN_USERNAME</code> و<code>P2_ADMIN_PASSWORD</code>.
          </div>
        </form>
      </div>
    </div>
  );
}
