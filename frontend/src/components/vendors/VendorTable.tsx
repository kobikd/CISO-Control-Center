import { VendorRow } from '../../api/supplyChain'
import { VendorChip } from './VendorChip'

interface Props {
  rows: VendorRow[]
  onSelect?: (vendor: VendorRow) => void
  onDelete?: (vendor: { id: number; name: string }) => void
}

const COLS_BASE = 'grid-cols-[2fr_80px_100px_100px_90px_70px_70px]'
const COLS_DEL  = 'grid-cols-[2fr_80px_100px_100px_90px_70px_70px_36px]'

export function VendorTable({ rows, onSelect, onDelete }: Props) {
  const cols = onDelete ? COLS_DEL : COLS_BASE

  if (rows.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded p-6 text-center text-slate-500 text-sm">
        No vendors match the current filters.
      </div>
    )
  }

  return (
    <div className="bg-slate-900 border border-slate-800 rounded overflow-hidden">
      {/* Header */}
      <div className={`grid ${cols} px-3.5 py-2.5 text-[11px] uppercase tracking-wide text-slate-400 border-b border-slate-800`}>
        <div>Vendor</div>
        <div>Tier</div>
        <div>Status</div>
        <div title="Assets detected via web recon">Detected</div>
        <div title="Assets linked via SCA libraries">Libraries</div>
        <div>Teams</div>
        <div>KEV</div>
        {onDelete && <div />}
      </div>

      {/* Rows */}
      {rows.map(v => (
        <div
          key={v.id}
          onClick={() => onSelect?.(v)}
          className={`grid ${cols} px-3.5 py-3 border-b border-slate-800 items-center last:border-b-0 ${onSelect ? 'cursor-pointer hover:bg-slate-800/60' : ''} transition-colors`}
        >
          <div>
            <div className="font-semibold text-slate-100 truncate">{v.name}</div>
            <div className="text-[11px] text-slate-500 font-mono">{v.slug}</div>
          </div>
          <div>
            <VendorChip variant={v.tier as 'tier_1' | 'tier_2' | 'tier_3'}>
              {v.tier.replace('_', ' ').toUpperCase()}
            </VendorChip>
          </div>
          <div>
            {v.breach_status === 'active_incident'
              ? <VendorChip variant="breached">BREACHED</VendorChip>
              : v.breach_status === 'disclosed'
              ? <VendorChip variant="disclosed">DISCLOSED</VendorChip>
              : <VendorChip variant="ok">OK</VendorChip>}
          </div>
          <div className={v.detected_assets > 0 ? 'text-indigo-300 font-semibold' : 'text-slate-500'}>
            {v.detected_assets > 0 ? `${v.detected_assets} asset${v.detected_assets !== 1 ? 's' : ''}` : '—'}
          </div>
          <div className="text-slate-400">
            {v.blast_radius_assets > 0 ? `${v.blast_radius_assets}` : '—'}
          </div>
          <div className="text-slate-400">{v.teams || '—'}</div>
          <div className={v.kev_count > 0 ? 'text-red-300 font-semibold' : 'text-slate-500'}>
            {v.kev_count || '—'}
          </div>
          {onDelete && (
            <button
              onClick={e => { e.stopPropagation(); onDelete({ id: v.id, name: v.name }) }}
              title="Delete vendor"
              className="text-slate-600 hover:text-red-400 text-base leading-none px-1 transition-colors"
            >✕</button>
          )}
        </div>
      ))}
    </div>
  )
}
