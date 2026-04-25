import { useState } from 'react'
import { createVendor, VendorCreateInput, VendorCriticality } from '../../api/vendors'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

function slugify(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')
}

export function AddVendorModal({ open, onClose, onCreated }: Props) {
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugTouched, setSlugTouched] = useState(false)
  const [website, setWebsite] = useState('')
  const [criticality, setCriticality] = useState<VendorCriticality>('tier_3')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  if (!open) return null

  function onNameChange(v: string) {
    setName(v)
    if (!slugTouched) setSlug(slugify(v))
  }

  function onSlugChange(v: string) {
    setSlug(v)
    setSlugTouched(true)
  }

  async function submit() {
    setError(null)
    setSubmitting(true)
    try {
      const payload: VendorCreateInput = { name, slug, website: website || null, criticality }
      await createVendor(payload)
      onCreated()
      onClose()
    } catch (e: any) {
      const s = e.response?.status
      if (s === 409) setError('A vendor with that name or slug already exists.')
      else if (s === 422) setError('Slug must be lowercase letters, numbers, and hyphens.')
      else setError('Failed to create vendor.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/60">
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-5 w-[440px]">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Add Vendor</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>

        <label className="block text-xs text-slate-400 mb-1" htmlFor="vendor-name">Name</label>
        <input id="vendor-name"
          className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm"
          value={name} onChange={e => onNameChange(e.target.value)} />

        <label className="block text-xs text-slate-400 mb-1" htmlFor="vendor-slug">Slug</label>
        <input id="vendor-slug"
          className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm font-mono"
          value={slug} onChange={e => onSlugChange(e.target.value)} />

        <label className="block text-xs text-slate-400 mb-1" htmlFor="vendor-site">Website</label>
        <input id="vendor-site"
          className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm"
          value={website} onChange={e => setWebsite(e.target.value)} placeholder="https://..." />

        <fieldset className="mb-4">
          <legend className="text-xs text-slate-400 mb-1">Criticality</legend>
          {(['tier_1', 'tier_2', 'tier_3'] as VendorCriticality[]).map(t => (
            <label key={t} className="inline-flex items-center mr-3 text-sm">
              <input type="radio" name="crit" value={t} checked={criticality === t}
                onChange={() => setCriticality(t)} className="mr-1" />
              {t === 'tier_1' ? 'Tier 1' : t === 'tier_2' ? 'Tier 2' : 'Tier 3'}
            </label>
          ))}
        </fieldset>

        {error && <p className="text-red-400 text-xs mb-2">{error}</p>}

        <div className="flex justify-end gap-2">
          <button onClick={onClose} className="text-slate-300 px-3 py-1.5 text-sm rounded">Cancel</button>
          <button onClick={submit} disabled={submitting || !name || !slug}
            className="bg-indigo-700 hover:bg-indigo-600 text-white px-3 py-1.5 text-sm rounded disabled:opacity-50">
            Add Vendor
          </button>
        </div>
      </div>
    </div>
  )
}
