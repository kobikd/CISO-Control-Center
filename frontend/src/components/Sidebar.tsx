import { NavLink } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

const navItems = [
  { to: '/',             label: 'Dashboard',    icon: '⊞' },
  { to: '/assets',       label: 'Assets',       icon: '◈' },
  { to: '/vendors',      label: 'Vendors',      icon: '◉' },
  { to: '/dependencies', label: 'Dependencies', icon: '⬡' },
  { to: '/web-libraries', label: 'Web Libraries', icon: '◐' },
  { to: '/intel',        label: 'Intel Hub',    icon: '◎' },
  { to: '/settings',     label: 'Settings',     icon: '⚙' },
]

export function Sidebar() {
  const { user } = useAuth()

  return (
    <aside className="w-[200px] flex-shrink-0 bg-surface border-r border-surface-3 flex flex-col h-screen sticky top-0">
      {/* Logo */}
      <div className="px-4 py-4 border-b border-surface-3 flex items-center gap-2">
        <div className="w-7 h-7 bg-gradient-to-br from-indigo-500 to-purple-600 rounded-md flex items-center justify-center text-white font-black text-xs flex-shrink-0">
          C³
        </div>
        <div>
          <div className="text-slate-100 font-bold text-[13px] leading-tight">CISO Control</div>
          <div className="text-slate-500 text-[10px]">Center</div>
        </div>
      </div>

      {/* Nav */}
      <nav className="flex-1 p-2 flex flex-col gap-0.5">
        {navItems.map(({ to, label, icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) =>
              `flex items-center gap-2 px-2.5 py-2 rounded-md text-[13px] transition-colors ${
                isActive
                  ? 'bg-indigo-950 text-accent font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-surface-2'
              }`
            }
          >
            <span className="text-sm">{icon}</span>
            {label}
          </NavLink>
        ))}
      </nav>

      {/* User */}
      {user && (
        <div className="px-4 py-3 border-t border-surface-3 flex items-center gap-2">
          {user.avatar_url ? (
            <img src={user.avatar_url} alt="" className="w-7 h-7 rounded-full flex-shrink-0" />
          ) : (
            <div className="w-7 h-7 rounded-full bg-surface-3 flex items-center justify-center text-xs text-slate-400 flex-shrink-0">
              {user.name?.[0] ?? user.email[0]}
            </div>
          )}
          <div className="overflow-hidden">
            <div className="text-slate-200 text-[11px] font-semibold truncate">{user.name ?? user.email}</div>
            <div className="text-slate-500 text-[10px] capitalize">{user.role}</div>
          </div>
        </div>
      )}
    </aside>
  )
}
