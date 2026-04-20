import axios from 'axios'

export interface User {
  id: number
  email: string
  name: string | null
  avatar_url: string | null
  role: 'admin' | 'analyst'
}

export async function getMe(): Promise<User> {
  const { data } = await axios.get<User>('/auth/me', { withCredentials: true })
  return data
}

export async function logout(): Promise<void> {
  await axios.post('/auth/logout', {}, { withCredentials: true })
}
