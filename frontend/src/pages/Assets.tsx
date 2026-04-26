import { useEffect, useRef, useState } from 'react'
import {
  listAssets, deleteAsset, scanAsset, listScanJobs, listDetections,
  Asset, ScanJobStatus,
} from '../api/assets'
import { AssetTable } from '../components/assets/AssetTable'
import { AddDomainModal } from '../components/assets/AddDomainModal'
import { AssetDetailDrawer } from '../components/assets/AssetDetailDrawer'

export function Assets() {
  const [rows, setRows] = useState<Asset[]>([])
  const [statuses, setStatuses] = useState<Record<number, ScanJobStatus | undefined>>({})
  const [counts, setCounts] = useState<Record<number, number>>({})
  const [addOpen, setAddOpen] = useState(false)
  const [detailId, setDetailId] = useState<number | null>(null)
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)

  async function refresh() {
    const page = await listAssets({ per_page: 50 })
    setRows(page.data)
    const newStatuses: Record<number, ScanJobStatus | undefined> = {}
    const newCounts: Record<number, number> = {}
    await Promise.all(page.data.map(async a => {
      const [jobs, dets] = await Promise.all([listScanJobs(a.id), listDetections(a.id)])
      newStatuses[a.id] = jobs[0]?.status
      newCounts[a.id] = dets.reduce((n, g) => n + g.signals.length, 0)
    }))
    setStatuses(newStatuses)
    setCounts(newCounts)
  }

  useEffect(() => { refresh() }, [])

  useEffect(() => {
    const anyActive = Object.values(statuses).some(s => s === 'pending' || s === 'running')
    if (anyActive && !pollRef.current) {
      pollRef.current = setInterval(refresh, 5000)
    } else if (!anyActive && pollRef.current) {
      clearInterval(pollRef.current)
      pollRef.current = null
    }
    return () => {
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null }
    }
  }, [statuses])

  async function onScan(id: number) { await scanAsset(id); await refresh() }
  async function onDelete(id: number) {
    if (!confirm('Soft-delete this asset? Detections will be removed.')) return
    await deleteAsset(id)
    await refresh()
  }

  return (
    <div className="p-6 space-y-6">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Assets</h1>
          <p className="text-slate-400 text-sm">External-facing domains and IP ranges</p>
        </div>
        <button onClick={() => setAddOpen(true)}
          className="bg-indigo-700 hover:bg-indigo-600 text-white text-sm px-3 py-1.5 rounded">
          + Add Domain
        </button>
      </header>

      <AssetTable rows={rows} statuses={statuses} detectionCounts={counts}
        onOpen={setDetailId} onScan={onScan} onDelete={onDelete} />

      <AddDomainModal open={addOpen} onClose={() => setAddOpen(false)} onCreated={refresh} />
      {detailId !== null && (
        <AssetDetailDrawer assetId={detailId} onClose={() => setDetailId(null)} />
      )}
    </div>
  )
}
