import axios from 'axios'

export type VendorCriticality = 'tier_1' | 'tier_2' | 'tier_3'
export type BreachStatus = 'none' | 'disclosed' | 'active_incident'

export interface Vendor {
  id: number
  name: string
  slug: string
  website: string | null
  criticality: VendorCriticality
  breach_status: BreachStatus
  breach_disclosed_at: string | null
  breach_notes: string | null
}

export interface VendorDetail extends Vendor {
  blast_radius_assets: number
  blast_radius_teams: number
  kev_matches: number
}

export interface PaginatedVendors {
  data: Vendor[]
  total: number
  page: number
  per_page: number
}

export interface UnmappedLibrary {
  id: number
  asset_id: number
  name: string
  ecosystem: string
  current_version: string | null
}

const base = '/api/v1'

export interface DetectedSignal {
  signal_type: string
  signal_value: string
  first_seen_at: string
  last_seen_at: string
}

export interface DetectedAsset {
  asset_id: number
  asset_name: string
  asset_url: string | null
  asset_type: string
  signals: DetectedSignal[]
  last_seen_at: string
}

export async function listVendors(params: {
  tier?: VendorCriticality
  breach_status?: BreachStatus
  domain?: string
} = {}): Promise<PaginatedVendors> {
  const { data } = await axios.get(`${base}/vendors`, {
    params,
    withCredentials: true,
  })
  return data
}

export async function getVendorDetectedAssets(id: number): Promise<DetectedAsset[]> {
  const { data } = await axios.get(`${base}/vendors/${id}/detected-assets`, { withCredentials: true })
  return data
}

export async function getVendor(id: number): Promise<VendorDetail> {
  const { data } = await axios.get(`${base}/vendors/${id}`, { withCredentials: true })
  return data
}

export async function patchVendor(
  id: number,
  patch: Partial<Pick<Vendor, 'criticality' | 'breach_status' | 'breach_notes' | 'website'>>,
): Promise<Vendor> {
  const { data } = await axios.patch(`${base}/vendors/${id}`, patch, { withCredentials: true })
  return data
}

export async function listUnmappedLibraries(): Promise<UnmappedLibrary[]> {
  const { data } = await axios.get(`${base}/libraries`, {
    params: { unmapped: true, per_page: 200 },
    withCredentials: true,
  })
  return data.data
}

export async function mapLibraryVendor(libraryId: number, vendorId: number): Promise<void> {
  await axios.post(
    `${base}/libraries/${libraryId}/map-vendor`,
    { vendor_id: vendorId },
    { withCredentials: true },
  )
}

export interface VendorCreateInput {
  name: string
  slug: string
  website?: string | null
  criticality?: VendorCriticality
}

export interface BlastRadius {
  libraries: number
  detections: number
}

export interface DeleteConflict {
  detail: string
  blast_radius: BlastRadius
}

export async function createVendor(input: VendorCreateInput): Promise<Vendor> {
  const { data } = await axios.post(`${base}/vendors`, input, { withCredentials: true })
  return data
}

export async function deleteVendor(id: number, force = false): Promise<DeleteConflict | null> {
  try {
    await axios.delete(`${base}/vendors/${id}`, {
      params: force ? { force: true } : {},
      withCredentials: true,
    })
    return null
  } catch (err: any) {
    if (err.response?.status === 409) return err.response.data as DeleteConflict
    throw err
  }
}
