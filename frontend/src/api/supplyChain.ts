import axios from 'axios'

export interface IncidentBanner {
  vendor_slug: string
  vendor_name: string
  title: string | null
  blast_radius_assets: number
  blast_radius_teams: number
  disclosed_at: string | null
  owning_team_name: string | null
  owning_team_slack: string | null
}

export interface TierStats {
  tier_1_vendors: number
  active_breaches: number
  kev_matches: number
  unowned_libraries: number
}

export interface VendorRow {
  id: number
  name: string
  slug: string
  tier: string
  breach_status: string
  blast_radius_assets: number
  detected_assets: number
  teams: number
  kev_count: number
}

export interface MatrixCell {
  vendor_id: number
  vendor_name: string
  tier: string
  has_breach: boolean
  kev_count: number
  has_eol: boolean
  has_gpl: boolean
  assets: number
  teams: number
}

export interface SupplyChainDashboard {
  active_incident: IncidentBanner | null
  tier_stats: TierStats
  vendors: VendorRow[]
  matrix: MatrixCell[]
}

export async function getSupplyChainDashboard(params: { domain?: string } = {}): Promise<SupplyChainDashboard> {
  const { data } = await axios.get('/api/v1/dashboard/supply-chain', {
    params,
    withCredentials: true,
  })
  return data
}
