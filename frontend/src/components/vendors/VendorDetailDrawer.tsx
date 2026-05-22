import { useEffect, useState } from 'react'
import { getVendorDetectedAssets, patchVendor, DetectedAsset } from '../../api/vendors'
import { VendorRow } from '../../api/supplyChain'
import { VendorChip } from './VendorChip'

interface Props {
  vendor: VendorRow | null
  isAdmin: boolean
  onClose: () => void
  onUpdated: () => void
}

function fmt(iso: string | null | undefined) {
  if (!iso) return '—'
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' })
}

const SIGNAL_COLOR: Record<string, string> = {
  script_src: 'bg-violet-900 text-violet-300',
  cookie:     'bg-amber-900 text-amber-300',
  header:     'bg-cyan-900 text-cyan-300',
  link_href:  'bg-emerald-900 text-emerald-300',
  tls_issuer: 'bg-blue-900 text-blue-300',
}

const TIER_LABELS = ['tier_1', 'tier_2', 'tier_3'] as const
const STATUS_LABELS = ['none', 'disclosed', 'active_incident'] as const

export function VendorDetailDrawer({ vendor, isAdmin, onClose, onUpdated }: Props) {
  const [assets, setAssets]     = useState<DetectedAsset[] | null>(null)
  const [expanded, setExpanded] = useState<number | null>(null)
  const [editing, setEditing]   = useState(false)
  const [saving, setSaving]     = useState(false)
  const [editTier, setEditTier]     = useState<string>('')
  const [editStatus, setEditStatus] = useState<string>('')
  const [editNotes, setEditNotes]   = useState<string>('')

  useEffect(() => {
    if (!vendor) return
    setAssets(null)
    setExpanded(null)
    setEditing(false)
    setEditTier(vendor.tier)
    setEditStatus(vendor.breach_status)
    setEditNotes('')
    getVendorDetectedAssets(vendor.id).then(setAssets)
  }, [vendor?.id])

  async function saveEdit() {
    if (!vendor) return
    setSaving(true)
    try {
      await patchVendor(vendor.id, {
        criticality: editTier as any,
        breach_status: editStatus as any,
        ...(editNotes ? { breach_notes: editNotes } : {}),
      })
      onUpdated()
      setEditing(false)
    } finally {
      setSaving(false)
    }
  }

  if (!vendor) return null

  return (
    <div className="fixed inset-0 z-40 flex">
      <div className="flex-1 bg-black/60" onClick={onClose} />
      <div className="w-[600px] bg-slate-950 border-l border-slate-800 flex flex-col overflow-hidden">

        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <h2 className="text-base font-bold truncate">{vendor.name}</h2>
            <VendorChip variant={vendor.tier as any}>
              {vendor.tier.replace('_', ' ').toUpperCase()}
            </VendorChip>
            {vendor.breach_status !== 'none' && (
              <VendorChip variant={vendor.breach_status === 'active_incident' ? 'breached' : 'disclosed'}>
                {vendor.breach_status === 'active_incident' ? 'BREACHED' : 'DISCLOSED'}
              </VendorChip>
            )}
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200 text-lg shrink-0 ml-2">✕</button>
        </div>

        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-6">

          {/* Quick stats */}
          <div className="grid grid-cols-3 gap-3">
            <div className="bg-slate-900 rounded p-3 border border-slate-800 text-center">
              <div className={`text-2xl font-bold ${vendor.detected_assets > 0 ? 'text-indigo-300' : 'text-slate-500'}`}>
                {vendor.detected_assets}
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">Detected on</div>
            </div>
            <div className="bg-slate-900 rounded p-3 border border-slate-800 text-center">
              <div className={`text-2xl font-bold ${vendor.blast_radius_assets > 0 ? 'text-slate-200' : 'text-slate-500'}`}>
                {vendor.blast_radius_assets}
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">Library assets</div>
            </div>
            <div className="bg-slate-900 rounded p-3 border border-slate-800 text-center">
              <div className={`text-2xl font-bold ${vendor.kev_count > 0 ? 'text-red-300' : 'text-slate-500'}`}>
                {vendor.kev_count}
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">KEV matches</div>
            </div>
          </div>

          {/* Edit controls (admin only) */}
          {isAdmin && !editing && (
            <button
              onClick={() => setEditing(true)}
              className="text-xs text-indigo-400 hover:text-indigo-200"
            >
              Edit tier / breach status
            </button>
          )}
          {isAdmin && editing && (
            <div className="bg-slate-900 border border-slate-800 rounded p-4 space-y-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1.5">Tier</label>
                <div className="flex gap-2">
                  {TIER_LABELS.map(t => (
                    <button
                      key={t}
                      onClick={() => setEditTier(t)}
                      className={`px-2 py-1 rounded text-xs font-mono ${editTier === t ? 'bg-indigo-700 text-white' : 'bg-slate-800 text-slate-400 hover:text-slate-200'}`}
                    >
                      {t.replace('_', ' ')}
                    </button>
                  ))}
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1.5">Breach status</label>
                <div className="flex gap-2">
                  {STATUS_LABELS.map(s => (
                    <button
                      key={s}
                      onClick={() => setEditStatus(s)}
                      className={`px-2 py-1 rounded text-xs ${editStatus === s ? 'bg-indigo-700 text-white' : 'bg-slate-800 text-slate-400 hover:text-slate-200'}`}
                    >
                      {s.replace('_', ' ')}
                    </button>
                  ))}
                </div>
              </div>
              {editStatus !== 'none' && (
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Notes</label>
                  <textarea
                    rows={2}
                    className="w-full bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-100 resize-none"
                    value={editNotes}
                    onChange={e => setEditNotes(e.target.value)}
                    placeholder="Breach details…"
                  />
                </div>
              )}
              <div className="flex gap-2 justify-end pt-1">
                <button onClick={() => setEditing(false)} className="text-slate-400 text-sm px-3 py-1.5 rounded">Cancel</button>
                <button
                  onClick={saveEdit} disabled={saving}
                  className="bg-indigo-700 hover:bg-indigo-600 text-white text-sm px-3 py-1.5 rounded disabled:opacity-50"
                >
                  {saving ? 'Saving…' : 'Save'}
                </button>
              </div>
            </div>
          )}

          {/* Detected assets */}
          <div>
            <h3 className="uppercase text-[11px] text-slate-400 tracking-wide mb-2">
              Detected on assets
            </h3>
            {assets === null ? (
              <p className="text-slate-500 text-sm">Loading…</p>
            ) : assets.length === 0 ? (
              <p className="text-slate-500 text-sm">Not detected on any scanned asset yet.</p>
            ) : (
              <ul className="space-y-2">
                {assets.map(a => {
                  const isOpen = expanded === a.asset_id
                  return (
                    <li key={a.asset_id} className="bg-slate-900 border border-slate-800 rounded overflow-hidden">
                      <button
                        className="w-full flex items-center justify-between px-3 py-2.5 text-left hover:bg-slate-800/60 transition-colors"
                        onClick={() => setExpanded(isOpen ? null : a.asset_id)}
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="text-xs px-1.5 py-0.5 bg-slate-800 rounded text-slate-400 uppercase">{a.asset_type}</span>
                            <span className="text-sm font-semibold text-slate-100 truncate">{a.asset_name}</span>
                          </div>
                          {a.asset_url && (
                            <div className="text-[11px] text-slate-500 font-mono mt-0.5 truncate">{a.asset_url}</div>
                          )}
                        </div>
                        <div className="text-right shrink-0 ml-3">
                          <div className="text-xs text-slate-400">{a.signals.length} signal{a.signals.length !== 1 ? 's' : ''}</div>
                          <div className="text-[11px] text-slate-500">{fmt(a.last_seen_at)}</div>
                        </div>
                      </button>
                      {isOpen && (
                        <div className="border-t border-slate-800 px-3 py-2 space-y-1.5">
                          {a.signals.map((s, i) => (
                            <div key={i} className="flex items-start gap-2 text-xs">
                              <span className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-mono ${SIGNAL_COLOR[s.signal_type] ?? 'bg-slate-800 text-slate-400'}`}>
                                {s.signal_type}
                              </span>
                              <span className="font-mono text-slate-300 break-all">{s.signal_value}</span>
                            </div>
                          ))}
                          <div className="text-[11px] text-slate-600 pt-0.5">
                            First seen {fmt(a.signals[0]?.first_seen_at)} · Last seen {fmt(a.last_seen_at)}
                          </div>
                        </div>
                      )}
                    </li>
                  )
                })}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
