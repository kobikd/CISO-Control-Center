import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { Sidebar } from './Sidebar'
import { AuthContext } from '../context/AuthContext'

const mockUser = { id: 1, email: 'admin@test.com', name: 'Admin', avatar_url: null, role: 'admin' as const }

function renderSidebar() {
  return render(
    <AuthContext.Provider value={{ user: mockUser, loading: false, setUser: () => {} }}>
      <MemoryRouter>
        <Sidebar />
      </MemoryRouter>
    </AuthContext.Provider>
  )
}

test('renders all nav links', () => {
  renderSidebar()
  expect(screen.getByText('Dashboard')).toBeInTheDocument()
  expect(screen.getByText('Assets')).toBeInTheDocument()
  expect(screen.getByText('Vendors')).toBeInTheDocument()
  expect(screen.getByText('Dependencies')).toBeInTheDocument()
  expect(screen.getByText('Intel Hub')).toBeInTheDocument()
  expect(screen.getByText('Settings')).toBeInTheDocument()
})

test('shows user email', () => {
  renderSidebar()
  expect(screen.getByText('Admin')).toBeInTheDocument()
})
