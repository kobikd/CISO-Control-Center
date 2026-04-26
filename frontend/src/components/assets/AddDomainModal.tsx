import { useState } from 'react'
import { createAsset } from '../../api/assets'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

export function AddDomainModal({ open, onClose, onCreated }: Props) {
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  if (!open) return null

  async function submit() {
    setError(null)
    if (!/^https?:\/\//.test(url)) {
      setError('URL must start with http:// or https://')
      return
    }
    setSubmitting(true)
    try {
      await createAsset({ name, url, type: 'domain' })
      onCreated()
      onClose()
    } catch {
      setError('Failed to create domain.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/60">
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-5 w-[440px]">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Add Domain</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>

        <label className="block text-xs text-slate-400 mb-1" htmlFor="dn-name">Name</label>
        <input id="dn-name"
          className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm"
          value={name} onChange={e => setName(e.target.value)} />

        <label className="block text-xs text-slate-400 mb-1" htmlFor="dn-url">URL</label>
        <input id="dn-url"
          className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm font-mono"
          placeholder="https://auth.example.com"
          value={url} onChange={e => setUrl(e.target.value)} />

        {error && <p className="text-red-400 text-xs mb-2">{error}</p>}

        <div className="flex justify-end gap-2">
          <button onClick={onClose} className="text-slate-300 px-3 py-1.5 text-sm rounded">Cancel</button>
          <button onClick={submit} disabled={submitting || !name || !url}
            className="bg-indigo-700 hover:bg-indigo-600 text-white px-3 py-1.5 text-sm rounded disabled:opacity-50">
            Add Domain
          </button>
        </div>
      </div>
    </div>
  )
}
