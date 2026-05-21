import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { WebLibraries } from './WebLibraries'
import * as api from '../api/webLibraries'

vi.mock('../api/webLibraries')

const mockList = api.listWebLibraries as ReturnType<typeof vi.fn>

beforeEach(() => {
  mockList.mockReset()
})

const fixture = {
  items: [
    {
      id: 1,
      asset: { id: 10, name: 'example.com', url: 'https://example.com' },
      library_name: 'jquery',
      display_name: 'jQuery',
      version: '1.7.0',
      is_vulnerable: true,
      severity_max: 'high' as const,
      vulnerability_count: 2,
      is_self_hosted: false,
      has_sri: false,
      last_seen_at: '2026-05-20T12:00:00Z',
    },
    {
      id: 2,
      asset: { id: 10, name: 'example.com', url: 'https://example.com' },
      library_name: 'react',
      display_name: 'React',
      version: '18.2.0',
      is_vulnerable: false,
      severity_max: null,
      vulnerability_count: 0,
      is_self_hosted: false,
      has_sri: true,
      last_seen_at: '2026-05-20T12:00:00Z',
    },
  ],
  total: 2,
  page: 1,
  page_size: 50,
}

describe('WebLibraries page', () => {
  it('renders the list from the API', async () => {
    mockList.mockResolvedValueOnce(fixture)
    render(<MemoryRouter><WebLibraries /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByText('jQuery')).toBeInTheDocument()
      expect(screen.getByText('React')).toBeInTheDocument()
    })
  })

  it('shows vulnerability glyph only on vulnerable rows', async () => {
    mockList.mockResolvedValueOnce(fixture)
    render(<MemoryRouter><WebLibraries /></MemoryRouter>)
    await waitFor(() => {
      const jqRow = screen.getByText('jQuery').closest('tr')!
      const reactRow = screen.getByText('React').closest('tr')!
      expect(jqRow.textContent).toContain('⚠')
      expect(reactRow.textContent).not.toContain('⚠')
    })
  })

  it('toggling vulnerable filter triggers a refetch with vulnerable=true', async () => {
    mockList.mockResolvedValue(fixture)
    render(<MemoryRouter><WebLibraries /></MemoryRouter>)
    await waitFor(() => expect(mockList).toHaveBeenCalledTimes(1))
    fireEvent.click(screen.getByLabelText('Vulnerable only'))
    await waitFor(() => {
      const lastCall = mockList.mock.calls.at(-1)?.[0]
      expect(lastCall?.vulnerable).toBe(true)
    })
  })

  it('renders empty state when API returns no items', async () => {
    mockList.mockResolvedValueOnce({ items: [], total: 0, page: 1, page_size: 50 })
    render(<MemoryRouter><WebLibraries /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByText(/no third-party libraries/i)).toBeInTheDocument()
    })
  })
})
