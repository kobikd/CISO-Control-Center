import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useAuth } from '../context/AuthContext'
import { getSupplyChainDashboard, SupplyChainDashboard, VendorRow } from '../api/supplyChain'
import { IncidentBanner } from '../components/vendors/IncidentBanner'
import { TierStatCards } from '../components/vendors/TierStatCards'
import { VendorTable } from '../components/vendors/VendorTable'
import { RiskMatrix } from '../components/vendors/RiskMatrix'
import { UnmappedDrawer } from '../components/vendors/UnmappedDrawer'
import { AddVendorModal } from '../components/vendors/AddVendorModal'
import { VendorDeleteDialog } from '../components/vendors/VendorDeleteDialog'
import { VendorDetailDrawer } from '../components/vendors/VendorDetailDrawer'

type TierFilter   = 'all' | 'tier_1' | 'tier_2' | 'tier_3'
type StatusFilter = 'all' | 'none' | 'disclosed' | 'active_incident'
type SourceFilter = 'all' | 'connected' | 'detected' | 'libraries'

const TIER_OPTS: { value: TierFilter; label: string }[] = [
  { value: 'all',    label: 'All tiers' },
  { value: 'tier_1', label: 'Tier 1' },
  { value: 'tier_2', label: 'Tier 2' },
  { value: 'tier_3', label: 'Tier 3' },
]
const STATUS_OPTS: { value: StatusFilter; label: string }[] = [
  { value: 'all',             label: 'Any status' },
  { value: 'active_incident', label: 'Active incident' },
  { value: 'disclosed',       label: 'Disclosed' },
  { value: 'none',            label: 'Clean' },
]
const SOURCE_OPTS: { value: SourceFilter; label: string }[] = [
  { value: 'connected', label: 'Connected to assets' },
  { value: 'all',       label: 'All vendors' },
  { value: 'detected',  label: 'Web detected' },
  { value: 'libraries', label: 'In libraries' },
]

function FilterChip({ active, onClick, children }: {
  active: boolean; onClick: () => void; children: React.ReactNode
}) {
  return (
    <button
      onClick={onClick}
      className={`px-2.5 py-1 rounded text-xs transition-colors whitespace-nowrap ${
        active ? 'bg-indigo-700 text-white' : 'bg-slate-800 text-slate-400 hover:text-slate-200'
      }`}
    >
      {children}
    </button>
  )
}

export function Vendors() {
  const { user } = useAuth()
  const [data,    setData]    = useState<SupplyChainDashboard | null>(null)
  const [loading, setLoading] = useState(false)

  // filters
  const [search,  setSearch]  = useState('')
  const [domain,  setDomain]  = useState('')
  const [tierF,   setTierF]   = useState<TierFilter>('all')
  const [statusF, setStatusF] = useState<StatusFilter>('all')
  const [sourceF, setSourceF] = useState<SourceFilter>('connected')

  // UI state
  const [drawerOpen,   setDrawerOpen]   = useState(false)
  const [addOpen,      setAddOpen]      = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<{ id: number; name: string } | null>(null)
  const [selected,     setSelected]     = useState<VendorRow | null>(null)

  const isAdmin = user?.role === 'admin'

  // debounced domain so we don't fire on every keystroke
  const [debouncedDomain, setDebouncedDomain] = useState('')
  const domainTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const handleDomainChange = (v: string) => {
    setDomain(v)
    if (domainTimer.current) clearTimeout(domainTimer.current)
    domainTimer.current = setTimeout(() => setDebouncedDomain(v.trim()), 400)
  }

  const load = useCallback((d?: string) => {
    setLoading(true)
    getSupplyChainDashboard(d ? { domain: d } : {})
      .then(setData)
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => { load() }, [load])
  useEffect(() => { load(debouncedDomain || undefined) }, [debouncedDomain, load])

  const filtered = useMemo(() => {
    if (!data) return []
    let rows = data.vendors
    if (search.trim()) {
      const q = search.trim().toLowerCase()
      rows = rows.filter(v => v.name.toLowerCase().includes(q) || v.slug.toLowerCase().includes(q))
    }
    if (tierF !== 'all')   rows = rows.filter(v => v.tier === tierF)
    if (statusF !== 'all') rows = rows.filter(v => v.breach_status === statusF)
    if (sourceF === 'connected')  rows = rows.filter(v => v.detected_assets > 0 || v.blast_radius_assets > 0)
    if (sourceF === 'detected')  rows = rows.filter(v => v.detected_assets > 0)
    if (sourceF === 'libraries') rows = rows.filter(v => v.blast_radius_assets > 0)
    return rows
  }, [data, search, tierF, statusF, sourceF])

  const hasFilters = !!(search || debouncedDomain || tierF !== 'all' || statusF !== 'all' || sourceF !== 'connected')

  function clearFilters() {
    setSearch(''); setDomain(''); setDebouncedDomain(''); setTierF('all'); setStatusF('all'); setSourceF('connected')
  }

  if (!data) return <div className="p-6 text-slate-400">Loading supply chain…</div>

  return (
    <div className="p-6 space-y-6">
      <header className="flex items-center justify-between">
        <h1 className="text-xl font-bold">Vendors / Supply Chain</h1>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <button
              onClick={() => setAddOpen(true)}
              className="bg-indigo-700 hover:bg-indigo-600 text-white text-sm px-3 py-1.5 rounded"
            >
              + Add Vendor
            </button>
          )}
          <button
            onClick={() => setDrawerOpen(true)}
            className="bg-slate-800 hover:bg-slate-700 text-slate-100 text-sm px-3 py-1.5 rounded"
          >
            Unmapped ({data.tier_stats.unowned_libraries})
          </button>
        </div>
      </header>

      {data.active_incident && <IncidentBanner banner={data.active_incident} />}
      <TierStatCards stats={data.tier_stats} />

      {/* ── Filter bar ── */}
      <div className="bg-slate-900 border border-slate-800 rounded p-3 space-y-3">
        <div className="flex flex-wrap gap-2 items-center">
          <input
            type="text"
            placeholder="Search vendor name…"
            value={search}
            onChange={e => setSearch(e.target.value)}
            className="bg-slate-800 border border-slate-700 rounded px-2.5 py-1.5 text-sm text-slate-100 placeholder-slate-500 w-48 focus:outline-none focus:border-indigo-600"
          />
          <div className="relative">
            <input
              type="text"
              placeholder="Filter by domain…"
              value={domain}
              onChange={e => handleDomainChange(e.target.value)}
              className="bg-slate-800 border border-slate-700 rounded px-2.5 py-1.5 text-sm text-slate-100 placeholder-slate-500 w-48 focus:outline-none focus:border-indigo-600"
            />
            {loading && debouncedDomain && (
              <span className="absolute right-2 top-1/2 -translate-y-1/2 text-[10px] text-slate-500">…</span>
            )}
          </div>
          {hasFilters && (
            <button onClick={clearFilters} className="text-xs text-slate-500 hover:text-slate-300">
              Clear filters
            </button>
          )}
        </div>
        <div className="flex flex-wrap gap-2 items-center">
          <div className="flex gap-1">
            {TIER_OPTS.map(o => (
              <FilterChip key={o.value} active={tierF === o.value} onClick={() => setTierF(o.value)}>
                {o.label}
              </FilterChip>
            ))}
          </div>
          <div className="w-px bg-slate-700 self-stretch mx-0.5" />
          <div className="flex gap-1">
            {STATUS_OPTS.map(o => (
              <FilterChip key={o.value} active={statusF === o.value} onClick={() => setStatusF(o.value)}>
                {o.label}
              </FilterChip>
            ))}
          </div>
          <div className="w-px bg-slate-700 self-stretch mx-0.5" />
          <div className="flex gap-1">
            {SOURCE_OPTS.map(o => (
              <FilterChip key={o.value} active={sourceF === o.value} onClick={() => setSourceF(o.value)}>
                {o.label}
              </FilterChip>
            ))}
          </div>
        </div>
      </div>

      <div className="text-xs text-slate-500">
        {loading ? 'Filtering…' : `${filtered.length} vendor${filtered.length !== 1 ? 's' : ''}${hasFilters ? ' match filters' : ''}`}
      </div>

      <VendorTable
        rows={filtered}
        onSelect={setSelected}
        onDelete={isAdmin ? setDeleteTarget : undefined}
      />

      <section>
        <h2 className="uppercase text-xs text-slate-400 mb-2">Risk Matrix</h2>
        <RiskMatrix cells={data.matrix} />
      </section>

      <UnmappedDrawer open={drawerOpen} onClose={() => setDrawerOpen(false)} onMapped={() => load()} />
      <AddVendorModal open={addOpen} onClose={() => setAddOpen(false)} onCreated={() => load()} />
      {deleteTarget && (
        <VendorDeleteDialog
          vendor={deleteTarget}
          onClose={() => setDeleteTarget(null)}
          onDeleted={() => load()}
        />
      )}
      <VendorDetailDrawer
        vendor={selected}
        isAdmin={isAdmin}
        onClose={() => setSelected(null)}
        onUpdated={() => { load(); setSelected(null) }}
      />
    </div>
  )
}
