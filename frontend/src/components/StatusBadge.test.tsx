import { render, screen } from '@testing-library/react'
import { StatusBadge } from './StatusBadge'

test('renders critical badge with red styling', () => {
  render(<StatusBadge severity="critical" />)
  const badge = screen.getByText('CRITICAL')
  expect(badge).toBeInTheDocument()
  expect(badge).toHaveClass('bg-red-900')
})

test('renders high badge with amber styling', () => {
  render(<StatusBadge severity="high" />)
  expect(screen.getByText('HIGH')).toHaveClass('bg-amber-900')
})

test('renders clean badge with green styling', () => {
  render(<StatusBadge severity="clean" />)
  expect(screen.getByText('CLEAN')).toHaveClass('bg-green-900')
})
