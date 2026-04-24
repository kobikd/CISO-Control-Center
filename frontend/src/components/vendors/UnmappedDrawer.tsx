import { useEffect, useState } from 'react'
import {
  listUnmappedLibraries, mapLibraryVendor, listVendors,
  UnmappedLibrary, Vendor,
} from '../../api/vendors'

interface Props {
  open: boolean
  onClose: () => void
  onMapped: () => void
}

export function UnmappedDrawer({ open, onClose, onMapped }: Props) {
  const [libs, setLibs] = useState<UnmappedLibrary[]>([])
  const [vendors, setVendors] = useState<Vendor[]>([])
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!open) return
    setLoading(true)
    Promise.all([listUnmappedLibraries(), listVendors()])
      .then(([l, v]) => { setLibs(l); setVendors(v.data) })
      .finally(() => setLoading(false))
  }, [open])

  async function handleMap(libId: number, vendorId: number) {
    await mapLibraryVendor(libId, vendorId)
    setLibs(libs.filter(l => l.id !== libId))
    onMapped()
  }

  if (!open) return null
  return (
    <div className="fixed inset-0 z-40 flex">
      <div className="flex-1 bg-black/60" onClick={onClose} />
      <div className="w-[520px] bg-slate-950 border-l border-slate-800 p-5 overflow-y-auto">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Unmapped Libraries</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>
        {loading ? <p className="text-slate-400">Loading…</p>
          : libs.length === 0 ? <p className="text-slate-400">All libraries mapped.</p>
          : (
            <ul className="space-y-2">
              {libs.map(l => (
                <li key={l.id} className="bg-slate-900 rounded p-3 border border-slate-800">
                  <div className="font-semibold">{l.name}</div>
                  <div className="text-xs text-slate-400 mb-2">{l.ecosystem} · {l.current_version ?? 'no version'}</div>
                  <select
                    defaultValue=""
                    className="w-full bg-slate-800 text-slate-100 text-sm rounded px-2 py-1"
                    onChange={e => {
                      const vid = Number(e.target.value)
                      if (vid) handleMap(l.id, vid)
                    }}
                  >
                    <option value="">Map to vendor…</option>
                    {vendors.map(v => <option key={v.id} value={v.id}>{v.name}</option>)}
                  </select>
                </li>
              ))}
            </ul>
          )}
      </div>
    </div>
  )
}
