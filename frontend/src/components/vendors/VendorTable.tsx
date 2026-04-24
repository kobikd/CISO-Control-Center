import { VendorRow } from '../../api/supplyChain'
import { VendorChip } from './VendorChip'

interface Props {
  rows: VendorRow[]
}

export function VendorTable({ rows }: Props) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded">
      <div className="grid grid-cols-[2fr_1fr_1fr_1.5fr_1fr_1fr] px-3.5 py-2.5 text-[11px] uppercase text-slate-400 border-b border-slate-800">
        <div>Vendor</div><div>Tier</div><div>Status</div><div>Blast Radius</div><div>Teams</div><div>KEV</div>
      </div>
      {rows.map(v => (
        <div key={v.id} className="grid grid-cols-[2fr_1fr_1fr_1.5fr_1fr_1fr] px-3.5 py-3 border-b border-slate-800 items-center last:border-b-0">
          <div className="font-semibold">{v.name}</div>
          <div><VendorChip variant={v.tier as 'tier_1' | 'tier_2' | 'tier_3'}>{v.tier.replace('_', ' ').toUpperCase()}</VendorChip></div>
          <div>
            {v.breach_status === 'active_incident' ? <VendorChip variant="breached">BREACHED</VendorChip>
              : v.breach_status === 'disclosed' ? <VendorChip variant="disclosed">DISCLOSED</VendorChip>
              : <VendorChip variant="ok">OK</VendorChip>}
          </div>
          <div>{v.blast_radius_assets} assets</div>
          <div>{v.teams}</div>
          <div className={v.kev_count > 0 ? 'text-red-300' : ''}>{v.kev_count}</div>
        </div>
      ))}
    </div>
  )
}
