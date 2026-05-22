import { useEffect, useState } from 'react'
import { getDashboardSummary, DashboardSummary } from '../api/dashboard'

export function Dashboard() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null)

  useEffect(() => { getDashboardSummary().then(setSummary) }, [])

  const cards = [
    { label: 'Critical', value: summary?.open_critical },
    { label: 'High',     value: summary?.open_high },
    { label: 'Medium',   value: summary?.open_medium },
    { label: 'Assets',   value: summary?.total_assets },
  ]

  return (
    <div className="p-6">
      <h1 className="text-xl font-bold text-slate-100 mb-1">Dashboard</h1>
      <p className="text-slate-400 text-sm">Security posture overview</p>
      <div className="mt-6 grid grid-cols-4 gap-4">
        {cards.map(({ label, value }) => (
          <div key={label} className="bg-surface-2 rounded-lg p-4 border border-surface-3">
            <div className="text-2xl font-bold text-slate-100">
              {summary === null ? '—' : (value ?? 0)}
            </div>
            <div className="text-xs text-slate-400 mt-1">{label}</div>
          </div>
        ))}
      </div>
    </div>
  )
}
