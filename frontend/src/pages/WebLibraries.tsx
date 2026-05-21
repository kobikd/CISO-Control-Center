import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { listWebLibraries, WebLibraryListItem, WebLibraryListResponse, Severity } from '../api/webLibraries'

const SEVERITY_COLOR: Record<Severity, string> = {
  low:      'text-slate-400',
  medium:   'text-amber-400',
  high:     'text-orange-400',
  critical: 'text-red-400',
}

function fmtAgo(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime()
  const m = Math.floor(ms / 60000)
  if (m < 60) return `${m}m ago`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h ago`
  const d = Math.floor(h / 24)
  return `${d}d ago`
}

export function WebLibraries() {
  const [params, setParams] = useSearchParams()
  const [data, setData] = useState<WebLibraryListResponse | null>(null)
  const [loading, setLoading] = useState(true)

  const filters = useMemo(() => ({
    vulnerable: params.get('vulnerable') === 'true' ? true : undefined,
    library_name: params.get('library_name') || undefined,
    severity: (params.get('severity') || '').split(',').filter(Boolean) as Severity[],
    asset_id: params.get('asset_id') ? Number(params.get('asset_id')) : undefined,
    page: params.get('page') ? Number(params.get('page')) : 1,
  }), [params])

  useEffect(() => {
    setLoading(true)
    listWebLibraries({
      vulnerable: filters.vulnerable,
      library_name: filters.library_name,
      severity: filters.severity.length ? filters.severity : undefined,
      asset_id: filters.asset_id,
      page: filters.page,
    })
      .then(setData)
      .finally(() => setLoading(false))
  }, [filters])

  function updateParam(key: string, value: string | null) {
    const next = new URLSearchParams(params)
    if (value === null || value === '') next.delete(key)
    else next.set(key, value)
    next.delete('page') // reset to page 1 on any filter change
    setParams(next)
  }

  function goToPage(p: number) {
    const next = new URLSearchParams(params)
    next.set('page', String(p))
    setParams(next)
  }

  const items = data?.items ?? []
  const total = data?.total ?? 0
  const page = data?.page ?? 1
  const pageSize = data?.page_size ?? 50
  const totalPages = Math.max(1, Math.ceil(total / pageSize))
  const hasFilters = filters.vulnerable || filters.library_name || filters.severity.length || filters.asset_id

  return (
    <div className="p-6 max-w-[1400px]">
      <h1 className="text-xl font-bold text-slate-100 mb-4">Web Libraries</h1>

      {/* Filter bar */}
      <div className="flex gap-3 mb-4 items-center">
        <input
          aria-label="Search library name"
          placeholder="Search…"
          className="bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-100 w-48"
          defaultValue={filters.library_name ?? ''}
          onBlur={e => updateParam('library_name', e.target.value)}
        />
        <select
          aria-label="Severity filter"
          className="bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-sm text-slate-100"
          value={filters.severity[0] ?? ''}
          onChange={e => updateParam('severity', e.target.value || null)}
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input
            type="checkbox"
            aria-label="Vulnerable only"
            checked={filters.vulnerable === true}
            onChange={e => updateParam('vulnerable', e.target.checked ? 'true' : null)}
          />
          Vulnerable only
        </label>
        {hasFilters && (
          <button
            className="text-indigo-400 hover:text-indigo-200 text-sm"
            onClick={() => setParams(new URLSearchParams())}
          >
            Clear filters
          </button>
        )}
      </div>

      {/* Table */}
      {loading && !data ? (
        <p className="text-slate-400 text-sm">Loading…</p>
      ) : items.length === 0 ? (
        <p className="text-slate-400 text-sm">No third-party libraries match these filters.</p>
      ) : (
        <table className="w-full text-sm border-collapse">
          <thead>
            <tr className="text-left text-slate-400 border-b border-slate-800">
              <th className="py-2 px-2 w-6"></th>
              <th className="py-2 px-2">Library</th>
              <th className="py-2 px-2">Version</th>
              <th className="py-2 px-2">Asset</th>
              <th className="py-2 px-2">Posture</th>
              <th className="py-2 px-2">Vulns</th>
              <th className="py-2 px-2">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {items.map((row: WebLibraryListItem) => (
              <tr key={row.id} className="border-b border-slate-900 hover:bg-slate-900/50">
                <td className="py-2 px-2">
                  {row.is_vulnerable && row.severity_max && (
                    <span className={SEVERITY_COLOR[row.severity_max]} title={row.severity_max}>⚠</span>
                  )}
                </td>
                <td className="py-2 px-2 font-medium text-slate-100">{row.display_name}</td>
                <td className="py-2 px-2 font-mono text-xs text-slate-300">{row.version ?? '—'}</td>
                <td className="py-2 px-2 text-slate-300">{row.asset.name}</td>
                <td className="py-2 px-2 text-slate-400 text-xs">
                  {row.is_self_hosted ? 'self-host' : 'CDN'}
                  {row.has_sri ? ', SRI ✓' : ', no SRI'}
                </td>
                <td className="py-2 px-2 text-xs">
                  {row.vulnerability_count > 0
                    ? <span className={SEVERITY_COLOR[row.severity_max ?? 'medium']}>{row.vulnerability_count} {row.severity_max}</span>
                    : <span className="text-slate-500">—</span>}
                </td>
                <td className="py-2 px-2 text-slate-400 text-xs">{fmtAgo(row.last_seen_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {/* Pagination */}
      {total > 0 && (
        <div className="mt-4 flex items-center gap-4 text-sm text-slate-400">
          <button disabled={page <= 1} onClick={() => goToPage(page - 1)} className="disabled:opacity-30">◀</button>
          <span>Page {page} of {totalPages}</span>
          <button disabled={page >= totalPages} onClick={() => goToPage(page + 1)} className="disabled:opacity-30">▶</button>
          <span className="ml-2">Showing {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, total)} of {total}</span>
        </div>
      )}
    </div>
  )
}
