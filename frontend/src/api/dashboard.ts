import { apiClient } from './client'

export interface DashboardSummary {
  total_assets: number
  open_critical: number
  open_high: number
  open_medium: number
  open_low: number
}

export async function getDashboardSummary() {
  const { data } = await apiClient.get<DashboardSummary>('/dashboard/summary')
  return data
}
