import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { AssetDetailDrawer } from './AssetDetailDrawer'

const getAssetMock = vi.fn()
const listDetectionsMock = vi.fn()
const listScanJobsMock = vi.fn()
const updateAssetMock = vi.fn()
const listWebLibrariesForAssetMock = vi.fn()

vi.mock('../../api/assets', async () => {
  const actual: any = await vi.importActual('../../api/assets')
  return {
    ...actual,
    getAsset: (...a: any[]) => getAssetMock(...a),
    listDetections: (...a: any[]) => listDetectionsMock(...a),
    listScanJobs: (...a: any[]) => listScanJobsMock(...a),
    updateAsset: (...a: any[]) => updateAssetMock(...a),
  }
})

vi.mock('../../api/webLibraries', async () => {
  const actual: any = await vi.importActual('../../api/webLibraries')
  return {
    ...actual,
    listWebLibrariesForAsset: (...a: any[]) => listWebLibrariesForAssetMock(...a),
  }
})

const baseAsset = {
  id: 42, name: 'auth-service', url: 'https://auth.example.com',
  ip_range: null, type: 'domain', status: 'active',
  scan_interval_hours: 24, last_scan_at: '2026-04-25T10:00:00',
  next_scan_at: '2026-04-26T10:00:00', created_at: '2026-04-01T00:00:00',
}

describe('AssetDetailDrawer', () => {
  beforeEach(() => {
    listWebLibrariesForAssetMock.mockResolvedValue([])
  })

  it('shows asset name and URL in header', async () => {
    getAssetMock.mockResolvedValueOnce(baseAsset)
    listDetectionsMock.mockResolvedValueOnce([])
    listScanJobsMock.mockResolvedValueOnce([])
    render(<AssetDetailDrawer assetId={42} onClose={() => {}} />)
    await waitFor(() => expect(screen.getByText('auth-service')).toBeInTheDocument())
    expect(screen.getByText('https://auth.example.com')).toBeInTheDocument()
  })

  it('renders grouped detections and enriched scan history', async () => {
    getAssetMock.mockResolvedValueOnce(baseAsset)
    listDetectionsMock.mockResolvedValueOnce([{
      vendor: { id: 1, slug: 'cf', name: 'Cloudflare', criticality: 'tier_1',
                breach_status: 'none', website: null, breach_disclosed_at: null, breach_notes: null },
      signals: [
        { type: 'header', value: 'cf-ray: 8a1f', first_seen_at: '2026-04-25T00:00:00', last_seen_at: '2026-04-25T00:00:00' },
        { type: 'tls_issuer', value: 'Cloudflare, Inc.', first_seen_at: '2026-04-25T00:00:00', last_seen_at: '2026-04-25T00:00:00' },
      ],
    }])
    listScanJobsMock.mockResolvedValueOnce([
      { id: 7, type: 'web_recon', status: 'done', started_at: '2026-04-25T00:00:00', completed_at: '2026-04-25T00:00:01', error_message: null },
    ])
    render(<AssetDetailDrawer assetId={42} onClose={() => {}} />)
    await waitFor(() => expect(screen.getByText('Cloudflare')).toBeInTheDocument())
    expect(screen.getByText(/cf-ray/)).toBeInTheDocument()
    expect(screen.getByText(/Cloudflare, Inc\./)).toBeInTheDocument()
    expect(screen.getByText('web_recon')).toBeInTheDocument()
  })

  it('shows empty state when no detections', async () => {
    getAssetMock.mockResolvedValueOnce(baseAsset)
    listDetectionsMock.mockResolvedValueOnce([])
    listScanJobsMock.mockResolvedValueOnce([])
    render(<AssetDetailDrawer assetId={1} onClose={() => {}} />)
    await waitFor(() =>
      expect(screen.getByText(/no detections yet/i)).toBeInTheDocument()
    )
  })

  it('shows edit form and calls updateAsset on save', async () => {
    getAssetMock.mockResolvedValue(baseAsset)
    listDetectionsMock.mockResolvedValue([])
    listScanJobsMock.mockResolvedValue([])
    updateAssetMock.mockResolvedValueOnce({ ...baseAsset, name: 'new-name' })

    render(<AssetDetailDrawer assetId={42} onClose={() => {}} />)
    await waitFor(() => expect(screen.getByText('auth-service')).toBeInTheDocument())

    await userEvent.click(screen.getByRole('button', { name: /edit/i }))
    const nameInput = screen.getByDisplayValue('auth-service')
    await userEvent.clear(nameInput)
    await userEvent.type(nameInput, 'new-name')
    await userEvent.click(screen.getByRole('button', { name: /save/i }))

    expect(updateAssetMock).toHaveBeenCalledWith(42, expect.objectContaining({ name: 'new-name' }))
  })

  it('shows error_message for failed scans', async () => {
    getAssetMock.mockResolvedValueOnce(baseAsset)
    listDetectionsMock.mockResolvedValueOnce([])
    listScanJobsMock.mockResolvedValueOnce([
      { id: 8, type: 'web_recon', status: 'failed', started_at: '2026-04-25T00:00:00',
        completed_at: null, error_message: 'connection timeout' },
    ])
    render(<AssetDetailDrawer assetId={42} onClose={() => {}} />)
    await waitFor(() => expect(screen.getByText(/connection timeout/i)).toBeInTheDocument())
  })
})

describe('AssetDetailDrawer — Third-Party Libraries', () => {
  beforeEach(() => {
    // Default mocks for the asset/detections/jobs so the Promise.all resolves.
    getAssetMock.mockResolvedValue(baseAsset)
    listDetectionsMock.mockResolvedValue([])
    listScanJobsMock.mockResolvedValue([])
    listWebLibrariesForAssetMock.mockReset()
  })

  it('renders libraries returned by the API', async () => {
    listWebLibrariesForAssetMock.mockResolvedValueOnce([
      {
        id: 1, library_name: 'jquery', display_name: 'jQuery', version: '1.7.0',
        repository_url: 'https://github.com/jquery/jquery', homepage_url: 'https://jquery.com',
        is_self_hosted: false, has_sri: false,
        source_url: 'https://code.jquery.com/jquery-1.7.0.min.js',
        is_vulnerable: true, severity_max: 'medium',
        first_seen_at: '2026-05-12T18:30:00Z', last_seen_at: '2026-05-20T18:30:00Z',
        vulnerabilities: [{
          identifier: 'CVE-2020-11022', severity: 'medium',
          summary: 'XSS in jQuery', info_url: 'https://blog.jquery.com/',
        }],
        page_appearances: [{
          url: 'https://example.com/', first_seen_at: '2026-05-12T18:30:00Z', last_seen_at: '2026-05-20T18:30:00Z',
        }],
      },
    ])

    render(<AssetDetailDrawer assetId={1} onClose={() => {}} />)

    expect(await screen.findByText('jQuery')).toBeInTheDocument()
    expect(screen.getByText('1.7.0')).toBeInTheDocument()
    const repoLink = screen.getByText('↗repo').closest('a') as HTMLAnchorElement
    expect(repoLink.href).toBe('https://github.com/jquery/jquery')
    expect(repoLink.target).toBe('_blank')
  })

  it('renders empty state when no libraries', async () => {
    listWebLibrariesForAssetMock.mockResolvedValueOnce([])
    render(<AssetDetailDrawer assetId={1} onClose={() => {}} />)
    expect(await screen.findByText(/No third-party libraries detected/i)).toBeInTheDocument()
  })
})
