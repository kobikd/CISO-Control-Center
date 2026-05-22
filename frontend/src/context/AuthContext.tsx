import { createContext, useContext, useEffect, useState, ReactNode } from 'react'
import { getMe, User } from '../api/auth'

interface AuthContextValue {
  user: User | null
  loading: boolean
  setUser: (user: User | null) => void
}

const AuthContext = createContext<AuthContextValue>({
  user: null,
  loading: true,
  setUser: () => {},
})

export { AuthContext }

const DEV_USER: User = { id: 0, email: 'dev@local', name: 'Dev User', avatar_url: null, role: 'admin' }
const BYPASS = import.meta.env.VITE_DEV_AUTH_BYPASS === 'true'

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(BYPASS ? DEV_USER : null)
  const [loading, setLoading] = useState(!BYPASS)

  useEffect(() => {
    if (BYPASS) return
    getMe()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setLoading(false))
  }, [])

  return (
    <AuthContext.Provider value={{ user, loading, setUser }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  return useContext(AuthContext)
}
