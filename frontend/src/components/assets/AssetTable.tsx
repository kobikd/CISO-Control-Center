import type { Asset, ScanJobStatus } from '../../api/assets'
import { ScanStatusPill } from './ScanStatusPill'

interface Props {
  rows: Asset[]
  statuses: Record<number, ScanJobStatus | undefined>
  detectionCounts: Record<number, number>
  onOpen: (id: number) => void
  onScan: (id: number) => void
  onDelete: (id: number) => void
}

export function AssetTable({ rows, statuses, detectionCounts, onOpen, onScan, onDelete }: Props) {
  if (rows.length === 0) {
    return <p className="text-slate-500 text-sm">No domains yet. Add one above.</p>
  }
  return (
    <table className="w-full text-sm">
      <thead className="text-left text-xs uppercase text-slate-500">
        <tr>
          <th className="py-2">Domain</th>
          <th>Type</th>
          <th>Status</th>
          <th>Detections</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {rows.map(r => (
          <tr key={r.id} className="border-t border-slate-800 hover:bg-slate-900/40">
            <td className="py-2 cursor-pointer" onClick={() => onOpen(r.id)}>
              <div className="font-semibold text-slate-100">{r.name}</div>
              <div className="text-xs text-slate-500">{r.url ?? r.ip_range}</div>
            </td>
            <td className="text-slate-400">{r.type}</td>
            <td><ScanStatusPill status={statuses[r.id]} /></td>
            <td className="text-slate-300">{detectionCounts[r.id] ?? 0}</td>
            <td className="text-right">
              <button onClick={e => { e.stopPropagation(); onScan(r.id) }}
                className="text-xs text-indigo-400 hover:text-indigo-200 mr-3">Scan</button>
              <button onClick={e => { e.stopPropagation(); onDelete(r.id) }}
                className="text-xs text-slate-500 hover:text-red-400">Delete</button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
