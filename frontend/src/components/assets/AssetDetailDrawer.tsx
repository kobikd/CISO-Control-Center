import { useEffect, useState } from 'react'
import { listDetections, listScanJobs, VendorDetectionsGroup, ScanJobOut } from '../../api/assets'

interface Props {
  assetId: number
  onClose: () => void
}

export function AssetDetailDrawer({ assetId, onClose }: Props) {
  const [groups, setGroups] = useState<VendorDetectionsGroup[] | null>(null)
  const [jobs, setJobs] = useState<ScanJobOut[] | null>(null)

  useEffect(() => {
    Promise.all([listDetections(assetId), listScanJobs(assetId)])
      .then(([g, j]) => { setGroups(g); setJobs(j.slice(0, 5)) })
  }, [assetId])

  return (
    <div className="fixed inset-0 z-40 flex">
      <div className="flex-1 bg-black/60" onClick={onClose} />
      <div className="w-[560px] bg-slate-950 border-l border-slate-800 p-5 overflow-y-auto">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-bold">Asset Detail</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200">✕</button>
        </div>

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

        <h3 className="uppercase text-xs text-slate-400 mb-2">Recent Scans</h3>
        {jobs === null ? (
          <p className="text-slate-400 text-sm">Loading…</p>
        ) : jobs.length === 0 ? (
          <p className="text-slate-400 text-sm">No scan history.</p>
        ) : (
          <ul className="space-y-1 text-xs">
            {jobs.map(j => (
              <li key={j.id} className="flex justify-between">
                <span className="font-mono">{j.type}</span>
                <span className={
                  j.status === 'done'    ? 'text-emerald-300' :
                  j.status === 'failed'  ? 'text-red-300' :
                  j.status === 'running' ? 'text-amber-300' :
                                           'text-slate-400'
                }>{j.status}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
