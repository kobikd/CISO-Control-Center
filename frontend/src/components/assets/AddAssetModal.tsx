import { useState } from 'react'
import { createAsset, AssetType } from '../../api/assets'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

export function AddAssetModal({ open, onClose, onCreated }: Props) {
  const [type, setType]       = useState<AssetType>('domain')
  const [name, setName]       = useState('')
  const [url, setUrl]         = useState('')
  const [ipRange, setIpRange] = useState('')
  const [error, setError]     = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  if (!open) return null

  function reset() {
    setType('domain'); setName(''); setUrl(''); setIpRange(''); setError(null)
  }

  function handleClose() { reset(); onClose() }

  async function submit() {
    setError(null)
    if (type === 'domain' && !/^https?:\/\//.test(url)) {
      setError('URL must start with http:// or https://')
      return
    }
    setSubmitting(true)
    try {
      await createAsset({
        name,
        type,
        url: type === 'domain' ? url : null,
        ip_range: type !== 'domain' ? ipRange : null,
      })
      reset()
      onCreated()
      onClose()
    } catch {
      setError('Failed to create asset.')
    } finally {
      setSubmitting(false)
    }
  }

  const isDomainReady   = type === 'domain' && name && url
  const isRangeReady    = type !== 'domain' && name && ipRange
  const canSubmit       = !submitting && (isDomainReady || isRangeReady)

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/60">
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-5 w-[440px]">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Add Asset</h2>
          <button onClick={handleClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>

        <label className="block text-xs text-slate-400 mb-1" htmlFor="asset-type">Type</label>
        <select
          id="asset-type"
          aria-label="type"
          className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm text-slate-100"
          value={type}
          onChange={e => { setType(e.target.value as AssetType); setError(null) }}
        >
          <option value="domain">Domain</option>
          <option value="ip_range">IP Range</option>
          <option value="cidr">CIDR</option>
        </select>

        <label className="block text-xs text-slate-400 mb-1" htmlFor="asset-name">Name</label>
        <input
          id="asset-name"
          className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm"
          value={name}
          onChange={e => setName(e.target.value)}
        />

        {type === 'domain' ? (
          <>
            <label className="block text-xs text-slate-400 mb-1" htmlFor="asset-url">URL</label>
            <input
              id="asset-url"
              className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm font-mono"
              placeholder="https://auth.example.com"
              value={url}
              onChange={e => setUrl(e.target.value)}
            />
          </>
        ) : (
          <>
            <label className="block text-xs text-slate-400 mb-1" htmlFor="asset-ip">
              IP Range {type === 'cidr' ? '(CIDR notation)' : ''}
            </label>
            <input
              id="asset-ip"
              className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1.5 mb-3 text-sm font-mono"
              placeholder={type === 'cidr' ? '10.0.0.0/8' : '10.0.0.1–10.0.0.254'}
              value={ipRange}
              onChange={e => setIpRange(e.target.value)}
            />
          </>
        )}

        {error && <p className="text-red-400 text-xs mb-2">{error}</p>}

        <div className="flex justify-end gap-2">
          <button onClick={handleClose} className="text-slate-300 px-3 py-1.5 text-sm rounded">Cancel</button>
          <button
            onClick={submit}
            disabled={!canSubmit}
            className="bg-indigo-700 hover:bg-indigo-600 text-white px-3 py-1.5 text-sm rounded disabled:opacity-50"
          >
            Add Asset
          </button>
        </div>
      </div>
    </div>
  )
}
