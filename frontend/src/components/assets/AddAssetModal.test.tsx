import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { AddAssetModal } from './AddAssetModal'

const createAssetMock = vi.fn()
vi.mock('../../api/assets', async () => {
  const actual: any = await vi.importActual('../../api/assets')
  return { ...actual, createAsset: (...a: any[]) => createAssetMock(...a) }
})

describe('AddAssetModal', () => {
  beforeEach(() => createAssetMock.mockClear())
  it('submits domain with validated URL', async () => {
    createAssetMock.mockResolvedValueOnce({ id: 1 })
    const onCreated = vi.fn()
    render(<AddAssetModal open onClose={() => {}} onCreated={onCreated} />)

    await userEvent.type(screen.getByLabelText(/name/i), 'auth-service')
    await userEvent.type(screen.getByLabelText(/url/i), 'https://auth.example.com')
    await userEvent.click(screen.getByRole('button', { name: /add asset/i }))

    expect(createAssetMock).toHaveBeenCalledWith(expect.objectContaining({
      name: 'auth-service', url: 'https://auth.example.com', type: 'domain',
    }))
    expect(onCreated).toHaveBeenCalled()
  })

  it('rejects domain URL without scheme', async () => {
    render(<AddAssetModal open onClose={() => {}} onCreated={() => {}} />)
    await userEvent.type(screen.getByLabelText(/name/i), 'test')
    await userEvent.type(screen.getByLabelText(/url/i), 'no-scheme.com')
    await userEvent.click(screen.getByRole('button', { name: /add asset/i }))
    expect(screen.getByText(/must start with http/i)).toBeInTheDocument()
    expect(createAssetMock).not.toHaveBeenCalled()
  })

  it('switches to ip_range type and submits ip_range field', async () => {
    createAssetMock.mockResolvedValueOnce({ id: 2 })
    const onCreated = vi.fn()
    render(<AddAssetModal open onClose={() => {}} onCreated={onCreated} />)

    await userEvent.selectOptions(screen.getByLabelText(/type/i), 'ip_range')
    await userEvent.type(screen.getByLabelText(/name/i), 'corp-range')
    await userEvent.type(screen.getByLabelText(/ip range/i), '10.0.0.0/8')
    await userEvent.click(screen.getByRole('button', { name: /add asset/i }))

    expect(createAssetMock).toHaveBeenCalledWith(expect.objectContaining({
      name: 'corp-range', ip_range: '10.0.0.0/8', type: 'ip_range',
    }))
    expect(onCreated).toHaveBeenCalled()
  })

  it('switches to cidr type and submits ip_range field', async () => {
    createAssetMock.mockResolvedValueOnce({ id: 3 })
    const onCreated = vi.fn()
    render(<AddAssetModal open onClose={() => {}} onCreated={onCreated} />)

    await userEvent.selectOptions(screen.getByLabelText(/type/i), 'cidr')
    await userEvent.type(screen.getByLabelText(/name/i), 'vpn-subnet')
    await userEvent.type(screen.getByLabelText(/ip range/i), '192.168.1.0/24')
    await userEvent.click(screen.getByRole('button', { name: /add asset/i }))

    expect(createAssetMock).toHaveBeenCalledWith(expect.objectContaining({
      name: 'vpn-subnet', ip_range: '192.168.1.0/24', type: 'cidr',
    }))
    expect(onCreated).toHaveBeenCalled()
  })

  it('does not render when open=false', () => {
    render(<AddAssetModal open={false} onClose={() => {}} onCreated={() => {}} />)
    expect(screen.queryByText(/add asset/i)).not.toBeInTheDocument()
  })
})
