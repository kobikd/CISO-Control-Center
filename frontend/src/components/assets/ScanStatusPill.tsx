import type { ScanJobStatus } from '../../api/assets'

const COLOR: Record<ScanJobStatus, string> = {
  pending: 'bg-slate-700 text-slate-300',
  running: 'bg-amber-900 text-amber-200',
  done:    'bg-emerald-900 text-emerald-200',
  failed:  'bg-red-900 text-red-200',
}

export function ScanStatusPill({ status }: { status: ScanJobStatus | null | undefined }) {
  if (!status) return <span className="text-xs text-slate-500">—</span>
  return (
    <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide ${COLOR[status]}`}>
      {status}
    </span>
  )
}
