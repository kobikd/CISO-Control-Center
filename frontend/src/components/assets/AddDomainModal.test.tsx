import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi } from 'vitest'
import { AddDomainModal } from './AddDomainModal'

const createAssetMock = vi.fn()
vi.mock('../../api/assets', async () => {
  const actual: any = await vi.importActual('../../api/assets')
  return { ...actual, createAsset: (...a: any[]) => createAssetMock(...a) }
})

describe('AddDomainModal', () => {
  it('rejects URL without scheme', async () => {
    render(<AddDomainModal open onClose={() => {}} onCreated={() => {}} />)
    await userEvent.type(screen.getByLabelText(/name/i), 'auth-service')
    await userEvent.type(screen.getByLabelText(/url/i), 'auth.example.com')
    await userEvent.click(screen.getByRole('button', { name: /add domain/i }))
    expect(screen.getByText(/must start with http/i)).toBeInTheDocument()
    expect(createAssetMock).not.toHaveBeenCalled()
  })

  it('submits with type=domain', async () => {
    createAssetMock.mockResolvedValueOnce({ id: 99 })
    const onCreated = vi.fn()
    render(<AddDomainModal open onClose={() => {}} onCreated={onCreated} />)
    await userEvent.type(screen.getByLabelText(/name/i), 'auth-service')
    await userEvent.type(screen.getByLabelText(/url/i), 'https://auth.example.com')
    await userEvent.click(screen.getByRole('button', { name: /add domain/i }))
    expect(createAssetMock).toHaveBeenCalledWith(expect.objectContaining({
      name: 'auth-service', url: 'https://auth.example.com', type: 'domain',
    }))
    expect(onCreated).toHaveBeenCalled()
  })
})
