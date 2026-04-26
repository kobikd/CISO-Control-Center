import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi } from 'vitest'
import { AssetTable } from './AssetTable'

const sample = {
  id: 1, name: 'auth-service', url: 'https://auth.example.com',
  ip_range: null, type: 'domain' as const, status: 'active' as const,
  scan_interval_hours: 24, last_scan_at: null, next_scan_at: null,
  created_at: '2026-04-25T00:00:00',
}

describe('AssetTable', () => {
  it('renders row and fires callbacks', async () => {
    const onScan = vi.fn(); const onDelete = vi.fn(); const onOpen = vi.fn()
    render(
      <AssetTable rows={[sample]} statuses={{ 1: 'done' }} detectionCounts={{ 1: 5 }}
        onScan={onScan} onDelete={onDelete} onOpen={onOpen} />
    )
    expect(screen.getByText('auth-service')).toBeInTheDocument()
    expect(screen.getByText('5')).toBeInTheDocument()

    await userEvent.click(screen.getByText('auth-service'))
    expect(onOpen).toHaveBeenCalledWith(1)

    await userEvent.click(screen.getByRole('button', { name: /scan/i }))
    expect(onScan).toHaveBeenCalledWith(1)

    await userEvent.click(screen.getByRole('button', { name: /delete/i }))
    expect(onDelete).toHaveBeenCalledWith(1)
  })
})
