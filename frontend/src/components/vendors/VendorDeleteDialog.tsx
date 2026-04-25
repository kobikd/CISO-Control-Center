import { useState } from 'react'
import { deleteVendor, BlastRadius } from '../../api/vendors'

interface Props {
  vendor: { id: number; name: string }
  onClose: () => void
  onDeleted: () => void
}

export function VendorDeleteDialog({ vendor, onClose, onDeleted }: Props) {
  const [blastRadius, setBlastRadius] = useState<BlastRadius | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function tryDelete(force: boolean) {
    setSubmitting(true)
    setError(null)
    try {
      const conflict = await deleteVendor(vendor.id, force)
      if (conflict && !force) {
        setBlastRadius(conflict.blast_radius)
      } else {
        onDeleted()
        onClose()
      }
    } catch {
      setError('Delete failed.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/60">
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-5 w-[440px]">
        <h2 className="text-lg font-bold mb-2">Delete "{vendor.name}"?</h2>

        {!blastRadius ? (
          <p className="text-sm text-slate-400 mb-4">This action is permanent.</p>
        ) : (
          <p className="text-sm text-amber-300 mb-4">
            This vendor maps to <strong>{blastRadius.libraries} libraries</strong> and{' '}
            <strong>{blastRadius.detections} detections</strong>. Deleting will orphan the libraries
            (they'll appear in Unmapped) and remove detections.
          </p>
        )}

        {error && <p className="text-red-400 text-xs mb-2">{error}</p>}

        <div className="flex justify-end gap-2">
          <button onClick={onClose} className="text-slate-300 px-3 py-1.5 text-sm rounded">Cancel</button>
          <button onClick={() => tryDelete(blastRadius !== null)} disabled={submitting}
            className="bg-red-700 hover:bg-red-600 text-white px-3 py-1.5 text-sm rounded">
            {blastRadius ? 'Delete anyway' : 'Delete'}
          </button>
        </div>
      </div>
    </div>
  )
}
