import { useEffect, useState } from 'react'
import { useAuth } from '../context/AuthContext'
import { getSupplyChainDashboard, SupplyChainDashboard } from '../api/supplyChain'
import { IncidentBanner } from '../components/vendors/IncidentBanner'
import { TierStatCards } from '../components/vendors/TierStatCards'
import { VendorTable } from '../components/vendors/VendorTable'
import { RiskMatrix } from '../components/vendors/RiskMatrix'
import { UnmappedDrawer } from '../components/vendors/UnmappedDrawer'
import { AddVendorModal } from '../components/vendors/AddVendorModal'
import { VendorDeleteDialog } from '../components/vendors/VendorDeleteDialog'

export function Vendors() {
  const { user } = useAuth()
  const [data, setData] = useState<SupplyChainDashboard | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [addOpen, setAddOpen] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<{ id: number; name: string } | null>(null)
  const isAdmin = user?.role === 'admin'

  const refresh = () => getSupplyChainDashboard().then(setData)
  useEffect(() => { refresh() }, [])

  if (!data) return <div className="p-6 text-slate-400">Loading supply chain…</div>

  return (
    <div className="p-6 space-y-8">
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

      <section>
        <h2 className="uppercase text-xs text-slate-400 mb-2">Breach-First Triage</h2>
        {data.active_incident && <IncidentBanner banner={data.active_incident} />}
        <TierStatCards stats={data.tier_stats} />
        <VendorTable rows={data.vendors} onDelete={isAdmin ? setDeleteTarget : undefined} />
      </section>

      <section>
        <h2 className="uppercase text-xs text-slate-400 mb-2">Risk Matrix</h2>
        <RiskMatrix cells={data.matrix} />
      </section>

      <UnmappedDrawer open={drawerOpen} onClose={() => setDrawerOpen(false)} onMapped={refresh} />
      <AddVendorModal open={addOpen} onClose={() => setAddOpen(false)} onCreated={refresh} />
      {deleteTarget && (
        <VendorDeleteDialog
          vendor={deleteTarget}
          onClose={() => setDeleteTarget(null)}
          onDeleted={refresh}
        />
      )}
    </div>
  )
}
