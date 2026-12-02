import { requestJson } from './client'

export interface User {
  id: string
  username: string
  created_at: string
}

export interface LoginResponse {
  user?: User
  ok?: boolean
}

export interface RegisterResponse {
  id: string
  username: string
  created_at: string
}

export async function login(username: string, password: string): Promise<LoginResponse> {
  return requestJson<LoginResponse>('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
}

export async function register(
  username: string,
  password: string
): Promise<RegisterResponse> {
  return requestJson<RegisterResponse>('/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
}

export async function logout(): Promise<void> {
  return requestJson<void>('/api/auth/logout', {
    method: 'POST',
  })
}

export async function me(): Promise<User> {
  return requestJson<User>('/api/auth/me')
}
