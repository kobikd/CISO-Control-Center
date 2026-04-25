import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi } from 'vitest'
import { VendorDeleteDialog } from './VendorDeleteDialog'

const deleteVendorMock = vi.fn()
vi.mock('../../api/vendors', async () => {
  const actual: any = await vi.importActual('../../api/vendors')
  return { ...actual, deleteVendor: (...args: any[]) => deleteVendorMock(...args) }
})

describe('VendorDeleteDialog', () => {
  it('deletes immediately when no blast radius', async () => {
    deleteVendorMock.mockResolvedValueOnce(null)
    const onDeleted = vi.fn()
    render(<VendorDeleteDialog vendor={{ id: 7, name: 'Solo' }} onClose={() => {}} onDeleted={onDeleted} />)
    await userEvent.click(screen.getByRole('button', { name: /^delete$/i }))
    expect(deleteVendorMock).toHaveBeenCalledWith(7, false)
    expect(onDeleted).toHaveBeenCalled()
  })

  it('shows blast radius and escalates to force on confirm', async () => {
    deleteVendorMock
      .mockResolvedValueOnce({ detail: 'has refs', blast_radius: { libraries: 12, detections: 3 } })
      .mockResolvedValueOnce(null)
    const onDeleted = vi.fn()
    render(<VendorDeleteDialog vendor={{ id: 8, name: 'Pop' }} onClose={() => {}} onDeleted={onDeleted} />)
    await userEvent.click(screen.getByRole('button', { name: /^delete$/i }))
    expect(await screen.findByText(/12 libraries/)).toBeInTheDocument()
    expect(screen.getByText(/3 detections/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /delete anyway/i }))
    expect(deleteVendorMock).toHaveBeenLastCalledWith(8, true)
    expect(onDeleted).toHaveBeenCalled()
  })
})
