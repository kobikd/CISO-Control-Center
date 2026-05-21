import { apiClient } from './client'

export type Severity = 'low' | 'medium' | 'high' | 'critical'

export interface WebLibraryVuln {
  identifier: string
  severity: Severity
  summary: string
  info_url: string | null
}

export interface WebLibraryPageAppearance {
  url: string
  first_seen_at: string
  last_seen_at: string
}

export interface WebLibrary {
  id: number
  library_name: string
  display_name: string
  version: string | null
  repository_url: string | null
  homepage_url: string | null
  is_self_hosted: boolean
  has_sri: boolean
  source_url: string
  is_vulnerable: boolean
  severity_max: Severity | null
  first_seen_at: string
  last_seen_at: string
  vulnerabilities: WebLibraryVuln[]
  page_appearances: WebLibraryPageAppearance[]
}

export interface WebLibraryListItem {
  id: number
  asset: { id: number; name: string; url: string | null }
  library_name: string
  display_name: string
  version: string | null
  is_vulnerable: boolean
  severity_max: Severity | null
  vulnerability_count: number
  is_self_hosted: boolean
  has_sri: boolean
  last_seen_at: string
}

export interface WebLibraryListResponse {
  items: WebLibraryListItem[]
  total: number
  page: number
  page_size: number
}

export interface WebLibraryListFilters {
  vulnerable?: boolean
  library_name?: string
  severity?: Severity[]
  asset_id?: number
  page?: number
  page_size?: number
}

export async function listWebLibrariesForAsset(assetId: number): Promise<WebLibrary[]> {
  const { data } = await apiClient.get<{ libraries: WebLibrary[] }>(`/assets/${assetId}/web-libraries`)
  return data.libraries
}

export async function listWebLibraries(filters: WebLibraryListFilters = {}): Promise<WebLibraryListResponse> {
  const params: Record<string, string | number | boolean> = {}
  if (filters.vulnerable !== undefined) params.vulnerable = filters.vulnerable
  if (filters.library_name) params.library_name = filters.library_name
  if (filters.severity && filters.severity.length) params.severity = filters.severity.join(',')
  if (filters.asset_id !== undefined) params.asset_id = filters.asset_id
  if (filters.page !== undefined) params.page = filters.page
  if (filters.page_size !== undefined) params.page_size = filters.page_size
  const { data } = await apiClient.get<WebLibraryListResponse>('/web-libraries', { params })
  return data
}

export async function getWebLibrary(id: number): Promise<WebLibrary> {
  const { data } = await apiClient.get<WebLibrary>(`/web-libraries/${id}`)
  return data
}
