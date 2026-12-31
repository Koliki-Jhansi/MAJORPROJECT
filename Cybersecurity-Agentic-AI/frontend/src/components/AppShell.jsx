import {
  Activity,
  Bot,
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  MessageSquare,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Users,
} from 'lucide-react';
import { NavLink, Outlet } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';

const NAV_ITEMS = [
  { label: 'Overview', to: '/', icon: LayoutDashboard, badge: null },
  { label: 'Network Monitoring', to: '/monitoring', icon: Radar, badge: null },
  { label: 'Threat Detection', to: '/detections', icon: Activity, badge: null },
  { label: 'Agent Orchestrator', to: '/orchestrator', icon: Bot, badge: null },
  { label: 'Incidents & Response', to: '/incidents', icon: ShieldAlert, badge: null },
  { label: 'AI Assistant', to: '/assistant', icon: MessageSquare, badge: null },
  { label: 'Model Evaluation', to: '/evaluation', icon: Sliders, badge: null },
  { label: 'Model History', to: '/model-history', icon: History, badge: null },
  { label: 'Reports & Feedback', to: '/reports', icon: FileText, badge: null },
  { label: 'User Management', to: '/users', icon: Users, badge: null, adminOnly: true },
];

export default function AppShell() {
  const { user, logout } = useAuth();

  return (
    <div className="soc-layout">
      <aside className="soc-sidebar">
        <div className="soc-brand">
          <div className="brand-icon">
            <ShieldCheck size={22} />
          </div>
          <div>
            <div className="soc-brand-title">Agentic SOC</div>
            <div className="soc-brand-sub">Autonomous Defense</div>
          </div>
        </div>

        <nav className="soc-nav" aria-label="SOC Sidebar">
          {NAV_ITEMS.filter(
            (item) => !item.adminOnly || (user?.role || '').toLowerCase() === 'admin'
          ).map(({ label, to, icon: Icon, badge }) =>
            to ? (
              <NavLink
                key={label}
                to={to}
                end={to === '/'}
                className={({ isActive }) =>
                  `soc-nav-item ${isActive ? 'active' : ''}`
                }
              >
                <span className="soc-nav-item-main">
                  <Icon size={17} />
                  <span>{label}</span>
                </span>
              </NavLink>
            ) : (
              <div key={label} className="soc-nav-item disabled">
                <span className="soc-nav-item-main">
                  <Icon size={17} />
                  <span>{label}</span>
                </span>
                {badge ? <span className="badge badge-muted">{badge}</span> : null}
              </div>
            )
          )}
        </nav>

        <div className="soc-sidebar-footer">
          {user ? (
            <div className="user-chip">
              <div>
                <div className="user-chip-name">{user.username}</div>
                <div className="user-chip-email">{user.email}</div>
              </div>
              <span className="badge badge-cyan">{user.role}</span>
            </div>
          ) : null}

          <button type="button" className="btn btn-ghost" onClick={logout}>
            <LogOut size={16} />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      <div className="soc-main">
        <header className="soc-topbar">
          <span style={{ fontWeight: 600, fontSize: '0.95rem' }}>
            Security Operations Center
          </span>
          <div className="topbar-right">
            {user ? (
              <span className="topbar-user">
                {user.username} ({user.role})
              </span>
            ) : null}
            <span className="badge badge-cyan">Simulation Mode Active</span>
          </div>
        </header>

        <main className="soc-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
