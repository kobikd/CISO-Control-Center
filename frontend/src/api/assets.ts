import { apiClient } from './client'
import type { Vendor } from './vendors'

export type AssetType = 'domain' | 'ip_range' | 'cidr'
export type AssetStatus = 'active' | 'paused' | 'error'
export type ScanJobType = 'vuln_scan' | 'sca' | 'ssl_check' | 'web_recon'
export type ScanJobStatus = 'pending' | 'running' | 'done' | 'failed'

export interface Asset {
  id: number
  name: string
  url: string | null
  ip_range: string | null
  type: AssetType
  status: AssetStatus
  scan_interval_hours: number
  last_scan_at: string | null
  next_scan_at: string | null
  created_at: string
}

export interface AssetCreateInput {
  name: string
  url?: string | null
  ip_range?: string | null
  type: AssetType
  scan_interval_hours?: number
}

export interface AssetUpdateInput {
  name?: string
  status?: AssetStatus
  scan_interval_hours?: number
}

export interface PaginatedAssets {
  data: Asset[]
  total: number
  page: number
  per_page: number
}

export interface ScanJobOut {
  id: number
  type: ScanJobType
  status: ScanJobStatus
  started_at: string | null
  completed_at: string | null
  error_message?: string | null
}

export interface ScanPageOut {
  id: number
  url: string
  http_status: number | null
  detections_count: number
  screenshot_url: string | null
  error: string | null
  scanned_at: string
}

export interface SignalOut {
  type: string
  value: string
  first_seen_at: string
  last_seen_at: string
}

export interface VendorDetectionsGroup {
  vendor: Vendor
  signals: SignalOut[]
}

export async function listAssets(params: { page?: number; per_page?: number } = {}) {
  const { data } = await apiClient.get<PaginatedAssets>('/assets', { params })
  return data
}

export async function getAsset(id: number) {
  const { data } = await apiClient.get<Asset>(`/assets/${id}`)
  return data
}

export async function createAsset(input: AssetCreateInput) {
  const { data } = await apiClient.post<Asset>('/assets', input)
  return data
}

export async function updateAsset(id: number, input: AssetUpdateInput) {
  const { data } = await apiClient.patch<Asset>(`/assets/${id}`, input)
  return data
}

export async function deleteAsset(id: number) {
  await apiClient.delete(`/assets/${id}`)
}

export async function scanAsset(id: number) {
  const { data } = await apiClient.post<{ scan_job_id: number; status: string }>(`/assets/${id}/scan`)
  return data
}

export async function listScanJobs(id: number) {
  const { data } = await apiClient.get<{ data: ScanJobOut[] }>(`/assets/${id}/scan-jobs`)
  return data.data
}

export async function listDetections(id: number) {
  const { data } = await apiClient.get<VendorDetectionsGroup[]>(`/assets/${id}/detections`)
  return data
}

export async function listScanPages(assetId: number, jobId: number) {
  const { data } = await apiClient.get<{ data: ScanPageOut[] }>(`/assets/${assetId}/scan-jobs/${jobId}/pages`)
  return data.data
}
