import { TierStats } from '../../api/supplyChain'

interface Props {
  stats: TierStats
}

interface Card {
  label: string
  value: number
  accent: string
}

export function TierStatCards({ stats }: Props) {
  const cards: Card[] = [
    { label: 'Tier-1 Vendors',     value: stats.tier_1_vendors,     accent: 'text-slate-100' },
    { label: 'Active Breaches',    value: stats.active_breaches,    accent: 'text-red-300' },
    { label: 'KEV Matches',        value: stats.kev_matches,        accent: 'text-amber-300' },
    { label: 'Unowned Libraries',  value: stats.unowned_libraries,  accent: 'text-amber-300' },
  ]
  return (
    <div className="grid grid-cols-4 gap-3 mb-4">
      {cards.map(c => (
        <div key={c.label} className="bg-slate-900 border border-slate-800 rounded p-3">
          <div className="text-[11px] uppercase text-slate-400">{c.label}</div>
          <div className={`text-2xl font-bold mt-1 ${c.accent}`}>{c.value}</div>
        </div>
      ))}
    </div>
  )
}
