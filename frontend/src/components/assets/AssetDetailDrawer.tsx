import { useEffect, useState } from 'react'
import { getAsset, listDetections, listScanJobs, listScanPages, updateAsset,
         Asset, VendorDetectionsGroup, ScanJobOut, ScanPageOut, AssetStatus } from '../../api/assets'
import { listWebLibrariesForAsset, WebLibrary } from '../../api/webLibraries'

interface Props {
  assetId: number
  onClose: () => void
}

function fmt(iso: string | null) {
  if (!iso) return '—'
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' })
}

const STATUS_COLOR: Record<string, string> = {
  active: 'bg-emerald-900 text-emerald-200',
  paused: 'bg-slate-700 text-slate-300',
  error:  'bg-red-900 text-red-200',
}

const JOB_COLOR: Record<string, string> = {
  done:    'text-emerald-300',
  failed:  'text-red-300',
  running: 'text-amber-300',
  pending: 'text-slate-400',
}

export function AssetDetailDrawer({ assetId, onClose }: Props) {
  const [asset, setAsset]   = useState<Asset | null>(null)
  const [groups, setGroups] = useState<VendorDetectionsGroup[] | null>(null)
  const [jobs, setJobs]     = useState<ScanJobOut[] | null>(null)
  const [editing, setEditing]   = useState(false)
  const [editName, setEditName] = useState('')
  const [editStatus, setEditStatus]   = useState<AssetStatus>('active')
  const [editInterval, setEditInterval] = useState(24)
  const [saving, setSaving] = useState(false)
  const [expandedJobId, setExpandedJobId] = useState<number | null>(null)
  const [pagesCache, setPagesCache] = useState<Record<number, ScanPageOut[]>>({})
  const [pagesLoading, setPagesLoading] = useState<number | null>(null)
  const [libs, setLibs] = useState<WebLibrary[] | null>(null)
  const [libOpen, setLibOpen] = useState<Record<number, { vulns: boolean; pages: boolean }>>({})

  useEffect(() => {
    Promise.all([
      getAsset(assetId),
      listDetections(assetId),
      listScanJobs(assetId),
      listWebLibrariesForAsset(assetId),
    ])
      .then(([a, g, j, webLibs]) => {
        setAsset(a)
        setGroups(g)
        setJobs(j.slice(0, 5))
        setLibs(webLibs)
        setEditName(a.name)
        setEditStatus(a.status)
        setEditInterval(a.scan_interval_hours)
      })
  }, [assetId])

  async function togglePages(jobId: number) {
    if (expandedJobId === jobId) {
      setExpandedJobId(null)
      return
    }
    setExpandedJobId(jobId)
    if (!pagesCache[jobId]) {
      setPagesLoading(jobId)
      try {
        const pages = await listScanPages(assetId, jobId)
        setPagesCache(prev => ({ ...prev, [jobId]: pages }))
      } finally {
        setPagesLoading(null)
      }
    }
  }

  async function saveEdit() {
    if (!asset) return
    setSaving(true)
    try {
      const updated = await updateAsset(asset.id, {
        name: editName,
        status: editStatus,
        scan_interval_hours: editInterval,
      })
      setAsset(updated)
      setEditing(false)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex">
      <div className="flex-1 bg-black/60" onClick={onClose} />
      <div className="w-[560px] bg-slate-950 border-l border-slate-800 p-5 overflow-y-auto">

        {/* Header */}
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Asset Detail</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>

        {/* Asset info */}
        {asset && !editing && (
          <div className="bg-slate-900 rounded p-3 border border-slate-800 mb-5 space-y-1">
            <div className="flex items-center gap-2">
              <span className="font-semibold text-slate-100 text-base">{asset.name}</span>
              <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide ${STATUS_COLOR[asset.status] ?? ''}`}>
                {asset.status}
              </span>
              <span className="text-xs text-slate-500 px-1.5 py-0.5 bg-slate-800 rounded">{asset.type}</span>
            </div>
            <div className="text-xs text-slate-400 font-mono">{asset.url ?? asset.ip_range ?? '—'}</div>
            <div className="text-xs text-slate-500 flex gap-4 pt-1">
              <span>Last scan: <span className="text-slate-300">{fmt(asset.last_scan_at)}</span></span>
              <span>Next scan: <span className="text-slate-300">{fmt(asset.next_scan_at)}</span></span>
              <span>Interval: <span className="text-slate-300">{asset.scan_interval_hours}h</span></span>
            </div>
            <button
              onClick={() => setEditing(true)}
              className="mt-2 text-xs text-indigo-400 hover:text-indigo-200"
              aria-label="edit"
            >
              Edit
            </button>
          </div>
        )}

        {/* Edit form */}
        {asset && editing && (
          <div className="bg-slate-900 rounded p-3 border border-slate-800 mb-5 space-y-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Name</label>
              <input
                className="w-full bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-100"
                value={editName}
                onChange={e => setEditName(e.target.value)}
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Status</label>
              <select
                className="w-full bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-100"
                value={editStatus}
                onChange={e => setEditStatus(e.target.value as AssetStatus)}
              >
                <option value="active">active</option>
                <option value="paused">paused</option>
                <option value="error">error</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Scan interval (hours)</label>
              <input
                type="number" min={1}
                className="w-full bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-100"
                value={editInterval}
                onChange={e => setEditInterval(Number(e.target.value))}
              />
            </div>
            <div className="flex gap-2 justify-end">
              <button onClick={() => setEditing(false)} className="text-slate-400 text-sm px-3 py-1.5 rounded">Cancel</button>
              <button
                onClick={saveEdit} disabled={saving || !editName}
                className="bg-indigo-700 hover:bg-indigo-600 text-white text-sm px-3 py-1.5 rounded disabled:opacity-50"
                aria-label="save"
              >
                {saving ? 'Saving…' : 'Save'}
              </button>
            </div>
          </div>
        )}

        {!asset && <p className="text-slate-400 text-sm mb-4">Loading…</p>}

        {/* Detections */}
        <h3 className="uppercase text-xs text-slate-400 mb-2">Detections</h3>
        {groups === null ? (
          <p className="text-slate-400 text-sm">Loading…</p>
        ) : groups.length === 0 ? (
          <p className="text-slate-400 text-sm">
            No detections yet — scan is pending or no fingerprints matched.
          </p>
        ) : (
          <ul className="space-y-3 mb-6">
            {groups.map(g => (
              <li key={g.vendor.id} className="bg-slate-900 rounded p-3 border border-slate-800">
                <div className="flex items-center gap-2 mb-2">
                  <span className="text-xs px-1.5 py-0.5 bg-slate-800 rounded uppercase tracking-wide">
                    {g.vendor.criticality.replace('_', ' ')}
                  </span>
                  <span className="font-semibold">{g.vendor.name}</span>
                  <span className="text-xs text-slate-500">/{g.vendor.slug}</span>
                </div>
                <ul className="text-xs space-y-1">
                  {g.signals.map((s, i) => (
                    <li key={i} className="text-slate-300">
                      <span className="text-slate-500 mr-1">{s.type} →</span>
                      <span className="font-mono">{s.value}</span>
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        )}

        {/* Third-Party Libraries */}
        <h3 className="uppercase text-xs text-slate-400 mb-2">Third-Party Libraries</h3>
        {libs === null ? (
          <p className="text-slate-400 text-sm">Loading…</p>
        ) : libs.length === 0 ? (
          <p className="text-slate-400 text-sm mb-6">
            No third-party libraries detected. Scan is pending or no matches in the Retire.js DB.
          </p>
        ) : (
          <ul className="space-y-3 mb-6">
            {libs.map(lib => {
              const sevClass: Record<string, string> = {
                critical: 'bg-red-900 text-red-200',
                high:     'bg-orange-900 text-orange-200',
                medium:   'bg-amber-900 text-amber-200',
                low:      'bg-slate-700 text-slate-300',
              }
              const open = libOpen[lib.id] || { vulns: false, pages: false }
              const sourceHost = (() => {
                try { return new URL(lib.source_url).host } catch { return lib.source_url }
              })()
              return (
                <li key={lib.id} className="bg-slate-900 rounded p-3 border border-slate-800">
                  <div className="flex items-center gap-2 mb-1 flex-wrap">
                    {lib.is_vulnerable && lib.severity_max && (
                      <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide ${sevClass[lib.severity_max]}`}>
                        {lib.severity_max}
                      </span>
                    )}
                    <span className="font-semibold">{lib.display_name}</span>
                    {lib.version && <span className="text-xs font-mono text-slate-400">{lib.version}</span>}
                    {lib.repository_url && (
                      <a href={lib.repository_url} target="_blank" rel="noreferrer"
                         className="text-indigo-400 hover:text-indigo-200 text-xs">↗repo</a>
                    )}
                    {lib.homepage_url && (
                      <a href={lib.homepage_url} target="_blank" rel="noreferrer"
                         className="text-indigo-400 hover:text-indigo-200 text-xs">↗site</a>
                    )}
                  </div>
                  <div className="text-xs text-slate-500 mb-2">
                    {lib.is_self_hosted ? 'self-hosted' : 'CDN'} · {sourceHost} · {lib.has_sri ? 'SRI ✓' : 'no SRI'}
                  </div>
                  {lib.vulnerabilities.length > 0 && (
                    <div className="mb-1">
                      <button
                        onClick={() => setLibOpen(p => ({ ...p, [lib.id]: { ...open, vulns: !open.vulns } }))}
                        className="text-amber-400 hover:text-amber-200 text-xs"
                      >
                        ⚠ {lib.vulnerabilities.length} known vulnerabilit{lib.vulnerabilities.length === 1 ? 'y' : 'ies'} {open.vulns ? '▲' : '▼'}
                      </button>
                      {open.vulns && (
                        <ul className="mt-1 ml-3 text-xs space-y-1">
                          {lib.vulnerabilities.map((v, i) => (
                            <li key={i} className="text-slate-300">
                              <span className="font-mono">{v.identifier}</span> · <span className={sevClass[v.severity]?.split(' ')[1] ?? ''}>{v.severity}</span>
                              <span className="text-slate-400"> — {v.summary}</span>
                              {v.info_url && (
                                <a href={v.info_url} target="_blank" rel="noreferrer"
                                   className="ml-1 text-indigo-400 hover:text-indigo-200">↗</a>
                              )}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                  {lib.page_appearances.length > 0 && (
                    <div>
                      <button
                        onClick={() => setLibOpen(p => ({ ...p, [lib.id]: { ...open, pages: !open.pages } }))}
                        className="text-slate-400 hover:text-slate-200 text-xs"
                      >
                        Loaded on {lib.page_appearances.length} page{lib.page_appearances.length === 1 ? '' : 's'} {open.pages ? '▲' : '▼'}
                      </button>
                      {open.pages && (
                        <ul className="mt-1 ml-3 text-xs space-y-0.5 text-slate-400">
                          {lib.page_appearances.map((p, i) => (
                            <li key={i} className="font-mono truncate">{p.url}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        )}

        {/* Scan history */}
        <h3 className="uppercase text-xs text-slate-400 mb-2">Recent Scans</h3>
        {jobs === null ? (
          <p className="text-slate-400 text-sm">Loading…</p>
        ) : jobs.length === 0 ? (
          <p className="text-slate-400 text-sm">No scan history.</p>
        ) : (
          <ul className="space-y-2 text-xs">
            {jobs.map(j => {
              const isExpanded = expandedJobId === j.id
              const pages = pagesCache[j.id]
              return (
                <li key={j.id} className="bg-slate-900 rounded p-2 border border-slate-800">
                  <div className="flex justify-between items-center">
                    <span className="font-mono">{j.type}</span>
                    <span className={JOB_COLOR[j.status] ?? 'text-slate-400'}>{j.status}</span>
                  </div>
                  <div className="text-slate-500 mt-1 space-x-3">
                    <span>Started: {fmt(j.started_at)}</span>
                    {j.completed_at && <span>Completed: {fmt(j.completed_at)}</span>}
                  </div>
                  {j.error_message && (
                    <div className="text-red-400 mt-1 font-mono">{j.error_message}</div>
                  )}
                  {j.type === 'web_recon' && j.status === 'done' && (
                    <button
                      onClick={() => togglePages(j.id)}
                      className="mt-1.5 text-indigo-400 hover:text-indigo-200 text-xs"
                    >
                      {isExpanded ? '▲ Hide pages' : '▼ Crawled pages'}
                    </button>
                  )}
                  {isExpanded && (
                    <div className="mt-2">
                      {pagesLoading === j.id ? (
                        <p className="text-slate-500">Loading…</p>
                      ) : !pages || pages.length === 0 ? (
                        <p className="text-slate-500">No page data recorded.</p>
                      ) : (
                        <ul className="space-y-3">
                          {pages.map(p => (
                            <li key={p.id} className="border border-slate-700 rounded p-2 bg-slate-950">
                              <div className="flex items-start gap-3">
                                {/* Screenshot thumbnail */}
                                {p.screenshot_url && (
                                  <a href={p.screenshot_url} target="_blank" rel="noreferrer" className="shrink-0">
                                    <img
                                      src={p.screenshot_url}
                                      alt="screenshot"
                                      className="w-24 h-16 object-cover rounded border border-slate-700 hover:opacity-80 transition-opacity"
                                      onError={e => { (e.target as HTMLImageElement).style.display = 'none' }}
                                    />
                                  </a>
                                )}
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-2 flex-wrap">
                                    {p.http_status && (
                                      <span className={`px-1 py-0.5 rounded text-[10px] font-mono ${p.http_status < 400 ? 'bg-emerald-900 text-emerald-300' : 'bg-red-900 text-red-300'}`}>
                                        {p.http_status}
                                      </span>
                                    )}
                                    <span className="text-slate-400 font-mono truncate text-[11px]">{p.url}</span>
                                  </div>
                                  <div className="text-slate-500 mt-1">
                                    {p.detections_count > 0
                                      ? <span className="text-amber-400">{p.detections_count} detection{p.detections_count !== 1 ? 's' : ''}</span>
                                      : <span>no detections</span>
                                    }
                                    <span className="ml-2">{fmt(p.scanned_at)}</span>
                                  </div>
                                  {p.error && (
                                    <div className="text-red-400 font-mono mt-1 text-[11px]">{p.error}</div>
                                  )}
                                </div>
                              </div>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </div>
  )
}
