import { render, screen, waitFor } from '@testing-library/react'
import { AuthProvider, useAuth } from './AuthContext'
import { vi } from 'vitest'
import * as authApi from '../api/auth'

function TestChild() {
  const { user, loading } = useAuth()
  if (loading) return <div>Loading...</div>
  return <div>{user ? user.email : 'Not logged in'}</div>
}

test('shows loading then user email when authenticated', async () => {
  vi.spyOn(authApi, 'getMe').mockResolvedValue({
    id: 1, email: 'admin@test.com', name: 'Admin', avatar_url: null, role: 'admin',
  })
  render(<AuthProvider><TestChild /></AuthProvider>)
  expect(screen.getByText('Loading...')).toBeInTheDocument()
  await waitFor(() => expect(screen.getByText('admin@test.com')).toBeInTheDocument())
})

test('shows not logged in when unauthenticated', async () => {
  vi.spyOn(authApi, 'getMe').mockRejectedValue(new Error('401'))
  render(<AuthProvider><TestChild /></AuthProvider>)
  await waitFor(() => expect(screen.getByText('Not logged in')).toBeInTheDocument())
})
