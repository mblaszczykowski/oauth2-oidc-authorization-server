import { NavLink, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { DashboardPage } from './pages/DashboardPage'
import { KeysPage } from './pages/KeysPage'
import { InspectorPage } from './pages/InspectorPage'
import { LoginPage } from './pages/LoginPage'
import { CallbackPage } from './pages/CallbackPage'
import { signOut, useSession } from './lib/auth'

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard' },
  { to: '/inspector', label: 'JWT Inspector' },
  { to: '/keys', label: 'Signing Keys' },
]

export default function App() {
  return (
    <Routes>
      {/* Outside the layout: the callback runs while there is still no session, and it
          must not flash the login screen it is in the middle of completing. */}
      <Route path="/callback" element={<CallbackPage />} />
      <Route element={<ConsoleLayout />}>
        <Route path="/" element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/inspector" element={<InspectorPage />} />
        <Route path="/keys" element={<KeysPage />} />
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Route>
    </Routes>
  )
}

/**
 * The single gate. Because it reads the session from the store rather than from a route
 * guard, a token cleared anywhere — an expired refresh, a 401 on any admin call — lands
 * the operator back here on the next render, with no page left half-alive.
 */
function ConsoleLayout() {
  const session = useSession()
  const location = useLocation()

  if (!session) {
    // Remember where they were actually heading: a deep link to /keys should come back to
    // /keys, not to the dashboard.
    return <LoginPage returnTo={`${location.pathname}${location.search}`} />
  }

  return (
    <div className="min-h-screen">
      <nav className="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="mx-auto flex max-w-6xl items-center gap-6 px-6 py-3">
          <span className="font-semibold">MyAuth Console</span>
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                `text-sm ${isActive ? 'font-medium text-indigo-600 dark:text-indigo-400' : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'}`
              }
            >
              {item.label}
            </NavLink>
          ))}
          <div className="ml-auto flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span>
              signed in as <strong className="font-medium text-slate-700 dark:text-slate-200">{session.username}</strong>
            </span>
            <span aria-hidden="true">·</span>
            <button
              onClick={() => void signOut()}
              className="rounded-md px-2 py-1 text-slate-500 transition hover:bg-slate-100 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            >
              Sign out
            </button>
          </div>
        </div>
      </nav>

      <Outlet />
    </div>
  )
}
