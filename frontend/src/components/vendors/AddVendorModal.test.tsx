import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi } from 'vitest'
import { AddVendorModal } from './AddVendorModal'

vi.mock('../../api/vendors', async () => {
  const actual: any = await vi.importActual('../../api/vendors')
  return {
    ...actual,
    createVendor: vi.fn(async (input: any) => ({ id: 1, ...input, breach_status: 'none' })),
  }
})

describe('AddVendorModal', () => {
  it('auto-generates slug from name until user touches slug field', async () => {
    const user = userEvent.setup()
    render(<AddVendorModal open onClose={() => {}} onCreated={() => {}} />)
    const nameInput = screen.getByLabelText(/name/i)
    const slugInput = screen.getByLabelText(/slug/i) as HTMLInputElement
    await user.type(nameInput, 'Amazon Web Services')
    expect(slugInput.value).toBe('amazon-web-services')
  })

  it('stops auto-syncing slug after user edits it', async () => {
    const user = userEvent.setup()
    render(<AddVendorModal open onClose={() => {}} onCreated={() => {}} />)
    const nameInput = screen.getByLabelText(/name/i)
    const slugInput = screen.getByLabelText(/slug/i) as HTMLInputElement
    await user.type(nameInput, 'Stripe')
    await user.clear(slugInput)
    await user.type(slugInput, 'my-slug')
    await user.clear(nameInput)
    await user.type(nameInput, 'Different Name')
    expect(slugInput.value).toBe('my-slug')
  })

  it('submits and calls onCreated', async () => {
    const { createVendor } = await import('../../api/vendors')
    const onCreated = vi.fn()
    const user = userEvent.setup()
    render(<AddVendorModal open onClose={() => {}} onCreated={onCreated} />)
    await user.type(screen.getByLabelText(/name/i), 'Stripe')
    await user.click(screen.getByRole('button', { name: /add vendor/i }))
    expect(createVendor).toHaveBeenCalled()
    expect(onCreated).toHaveBeenCalled()
  })
})
