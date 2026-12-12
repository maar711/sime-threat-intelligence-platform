import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';

import { useApi } from '../lib/useApi';
import { clearSession, getStoredUser } from '../lib/api';

interface Health {
  status: string;
  version: string;
  last_batch?: { received_at: string } | null;
  engines: Record<string, boolean>;
}

const navItems = [
  { to: '/', label: 'لوحة القيادة', code: '01' },
  { to: '/incidents', label: 'الحوادث', code: '02' },
  { to: '/events', label: 'مستكشف الأحداث', code: '03' },
  { to: '/alerts', label: 'التنبيهات الأولية', code: '04' },
  { to: '/mitre', label: 'مصفوفة MITRE', code: '05' },
  { to: '/cti', label: 'استخبارات التهديد', code: '06' },
  { to: '/anomalies', label: 'كشف الشذوذ', code: '07' },
  { to: '/ai', label: 'نموذج الذكاء الاصطناعي', code: '13' },
  { to: '/hunt', label: 'التنقيب', code: '08' },
  { to: '/ingest', label: 'سجل الاستقبال', code: '12' },
];

const adminItems = [
  { to: '/connector', label: 'الموصّل والتكامل', code: '09' },
  { to: '/users', label: 'المستخدمون', code: '10' },
  { to: '/audit', label: 'سجل التدقيق', code: '11' },
];

export default function Layout() {
  const navigate = useNavigate();
  const location = useLocation();
  const user = getStoredUser();
  const [menuOpen, setMenuOpen] = useState(false);
  const { data: health } = useApi<Health>('/health', 60000);

  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  const logout = () => {
    clearSession();
    navigate('/login', { replace: true });
  };

  const isAdmin = user?.role === 'admin';

  return (
    <div className="app-shell">
      <aside className={`sidebar ${menuOpen ? 'is-open' : ''}`}>
        <div className="brand">
          <div className="brand__mark">S</div>
          <div>
            <strong>SIME Threat Intel</strong>
            <span>المشروع الثاني · منصة كشف التهديدات</span>
          </div>
        </div>

        <nav className="nav">
          <div className="nav__group-title">التحليل</div>
          {navItems.map((item) => (
            <NavLink key={item.to} end={item.to === '/'} to={item.to} className="nav__link">
              <span className="nav__code">{item.code}</span>
              <span>{item.label}</span>
            </NavLink>
          ))}
          {isAdmin ? (
            <>
              <div className="nav__group-title">الإدارة</div>
              {adminItems.map((item) => (
                <NavLink key={item.to} to={item.to} className="nav__link">
                  <span className="nav__code">{item.code}</span>
                  <span>{item.label}</span>
                </NavLink>
              ))}
            </>
          ) : null}
        </nav>

        <div className="sidebar__footer">
          <div className={`health-pill ${health?.status === 'healthy' ? 'is-good' : 'is-warn'}`}>
            <i />
            <span>{health?.status === 'healthy' ? 'المنصة سليمة' : 'حالة غير مؤكدة'}</span>
          </div>
          <div className="sidebar__version">v{health?.version ?? '1.0.0'} · project_2</div>
        </div>
      </aside>

      <div className="app-main">
        <header className="topbar">
          <button type="button" className="menu-toggle" onClick={() => setMenuOpen((value) => !value)} aria-label="القائمة">
            ☰
          </button>
          <div className="topbar__title">
            <span className="topbar__eyebrow">SIME SOC ECOSYSTEM</span>
            <strong>منصة كشف التهديدات والاستخبارات السيبرانية</strong>
          </div>
          <div className="topbar__actions">
            <div className="user-chip">
              <span className="user-chip__avatar">{user?.username?.slice(0, 1).toUpperCase() ?? '?'}</span>
              <div>
                <strong>{user?.username ?? 'مستخدم'}</strong>
                <span>{user?.role ?? '—'}</span>
              </div>
            </div>
            <button type="button" className="btn btn--ghost" onClick={logout}>
              خروج
            </button>
          </div>
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
