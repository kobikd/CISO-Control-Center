import axios from 'axios'

export interface Team {
  id: number
  name: string
  slug: string
  slack_channel: string | null
  jira_project_key: string | null
  contact_email: string | null
}

export async function listTeams(): Promise<Team[]> {
  const { data } = await axios.get('/api/v1/teams', { withCredentials: true })
  return data
}

export async function createTeam(payload: Omit<Team, 'id'>): Promise<Team> {
  const { data } = await axios.post('/api/v1/teams', payload, { withCredentials: true })
  return data
}

export async function patchTeam(id: number, patch: Partial<Omit<Team, 'id' | 'slug'>>): Promise<Team> {
  const { data } = await axios.patch(`/api/v1/teams/${id}`, patch, { withCredentials: true })
  return data
}
