import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuth } from './context/AuthContext'
import { Layout } from './components/Layout'
import { Login } from './pages/Login'
import { Dashboard } from './pages/Dashboard'
import { Assets } from './pages/Assets'
import { Vendors } from './pages/Vendors'
import { Dependencies } from './pages/Dependencies'
import { WebLibraries } from './pages/WebLibraries'
import { Intel } from './pages/Intel'
import { Settings } from './pages/Settings'

function AuthGuard({ children }: { children: React.ReactElement }) {
  const { user, loading } = useAuth()
  if (loading) return <div className="min-h-screen bg-surface flex items-center justify-center text-slate-400">Loading...</div>
  if (!user) return <Navigate to="/login" replace />
  return children
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/"
        element={
          <AuthGuard>
            <Layout />
          </AuthGuard>
        }
      >
        <Route index element={<Dashboard />} />
        <Route path="assets" element={<Assets />} />
        <Route path="vendors" element={<Vendors />} />
        <Route path="dependencies" element={<Dependencies />} />
        <Route path="web-libraries" element={<WebLibraries />} />
        <Route path="intel" element={<Intel />} />
        <Route path="settings" element={<Settings />} />
      </Route>
    </Routes>
  )
}
