import { MatrixCell } from '../../api/supplyChain'
import { VendorChip } from './VendorChip'

interface Props {
  cells: MatrixCell[]
}

function Heat({ label, tone }: { label: string; tone: 'red' | 'amber' | 'green' | 'neutral' }) {
  const styles = {
    red:     'bg-red-700 text-white font-bold',
    amber:   'bg-amber-700 text-white font-bold',
    green:   'bg-emerald-950 text-emerald-300',
    neutral: 'bg-slate-800 text-slate-400',
  }[tone]
  return (
    <div className={`h-6 rounded flex items-center justify-center text-[11px] ${styles}`}>
      {label}
    </div>
  )
}

export function RiskMatrix({ cells }: Props) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded overflow-hidden">
      <div className="grid grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr_1fr] px-3.5 py-2.5 text-[10px] uppercase text-slate-400 border-b border-slate-800">
        <div>Vendor</div><div>Breach</div><div>KEV</div><div>EOL</div><div>GPL</div><div>Assets</div><div>Teams</div>
      </div>
      {cells.map(c => (
        <div key={c.vendor_id} className="grid grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr_1fr] px-3.5 py-3 border-b border-slate-800 items-center last:border-b-0">
          <div className="font-semibold">
            {c.vendor_name} <VendorChip variant={c.tier as 'tier_1' | 'tier_2' | 'tier_3'}>{c.tier.replace('_', ' ').toUpperCase()}</VendorChip>
          </div>
          <Heat label={c.has_breach ? 'ACTIVE' : 'OK'} tone={c.has_breach ? 'red' : 'green'} />
          <Heat label={c.kev_count ? String(c.kev_count) : '0'} tone={c.kev_count ? 'red' : 'green'} />
          <Heat label={c.has_eol ? 'YES' : 'OK'} tone={c.has_eol ? 'amber' : 'green'} />
          <Heat label={c.has_gpl ? 'GPL' : 'OK'} tone={c.has_gpl ? 'amber' : 'green'} />
          <div className="font-bold">{c.assets}</div>
          <div>{c.teams}</div>
        </div>
      ))}
    </div>
  )
}
