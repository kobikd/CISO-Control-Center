import { render, screen, waitFor } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import { AssetDetailDrawer } from './AssetDetailDrawer'

const listDetectionsMock = vi.fn()
const listScanJobsMock = vi.fn()
vi.mock('../../api/assets', async () => {
  const actual: any = await vi.importActual('../../api/assets')
  return {
    ...actual,
    listDetections: (...a: any[]) => listDetectionsMock(...a),
    listScanJobs: (...a: any[]) => listScanJobsMock(...a),
  }
})

describe('AssetDetailDrawer', () => {
  it('renders grouped detections and scan history', async () => {
    listDetectionsMock.mockResolvedValueOnce([{
      vendor: { id: 1, slug: 'cf', name: 'Cloudflare', criticality: 'tier_1',
                breach_status: 'none', website: null, breach_disclosed_at: null, breach_notes: null },
      signals: [
        { type: 'header', value: 'cf-ray: 8a1f', first_seen_at: '2026-04-25T00:00:00', last_seen_at: '2026-04-25T00:00:00' },
        { type: 'tls_issuer', value: 'Cloudflare, Inc.', first_seen_at: '2026-04-25T00:00:00', last_seen_at: '2026-04-25T00:00:00' },
      ],
    }])
    listScanJobsMock.mockResolvedValueOnce([
      { id: 7, type: 'web_recon', status: 'done', started_at: '2026-04-25T00:00:00', completed_at: '2026-04-25T00:00:01' },
    ])
    render(<AssetDetailDrawer assetId={42} onClose={() => {}} />)
    await waitFor(() => expect(screen.getByText('Cloudflare')).toBeInTheDocument())
    expect(screen.getByText(/cf-ray/)).toBeInTheDocument()
    expect(screen.getByText(/Cloudflare, Inc\./)).toBeInTheDocument()
    expect(screen.getByText('web_recon')).toBeInTheDocument()
  })

  it('shows empty state when no detections', async () => {
    listDetectionsMock.mockResolvedValueOnce([])
    listScanJobsMock.mockResolvedValueOnce([])
    render(<AssetDetailDrawer assetId={1} onClose={() => {}} />)
    await waitFor(() =>
      expect(screen.getByText(/no detections yet/i)).toBeInTheDocument()
    )
  })
})
