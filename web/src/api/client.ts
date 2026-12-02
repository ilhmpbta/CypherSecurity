const API_BASE = '/api'

function getCookie(name: string): string | null {
  const value = `; ${document.cookie}`
  const parts = value.split(`; ${name}=`)
  if (parts.length === 2) {
    return parts.pop()?.split(';').shift() ?? null
  }
  return null
}

let csrfSeeded = false

async function ensureCsrfSeeded() {
  if (csrfSeeded) return
  try {
    // GET /api/auth/me sets the csrf_token cookie via the CSRF middleware,
    // regardless of whether the session is authenticated.
    await fetch(`${API_BASE}/auth/me`, { credentials: 'include' })
  } catch {
    // Ignore errors; the purpose is just to seed the csrf_token cookie.
  }
  csrfSeeded = true
}

export async function request(
  input: RequestInfo | URL,
  init?: RequestInit
): Promise<Response> {
  await ensureCsrfSeeded()

  const method = (init?.method ?? 'GET').toUpperCase()
  const isGet = method === 'GET' || method === 'HEAD' || method === 'OPTIONS'

  const headers: Record<string, string> = {}
  if (!isGet) {
    const token = getCookie('csrf_token')
    if (token) {
      headers['X-CSRF-Token'] = token
    }
  }

  if (init?.headers) {
    if (init.headers instanceof Headers) {
      init.headers.forEach((v, k) => {
        headers[k] = v
      })
    } else if (Array.isArray(init.headers)) {
      init.headers.forEach(([k, v]) => {
        headers[k] = v
      })
    } else {
      Object.assign(headers, init.headers)
    }
  }

  return fetch(input, {
    ...init,
    headers,
    credentials: 'include',
  })
}

export interface ApiError {
  error: string
  status: number
}

export async function requestJson<T = any>(
  input: RequestInfo | URL,
  init?: RequestInit
): Promise<T> {
  const res = await request(input, init)

  if (!res.ok) {
    let error: ApiError
    try {
      const body = (await res.json()) as { error?: string }
      error = { error: body.error ?? 'request failed', status: res.status }
    } catch {
      error = { error: `request failed with status ${res.status}`, status: res.status }
    }
    throw error
  }

  if (res.status === 204) {
    return undefined as unknown as T
  }

  return res.json()
}

export function isReauth(err: any): boolean {
  return err?.error === 'reauth_required'
}

export function isSessionExpired(err: any): boolean {
  return err?.error === 'unauthorized' || err?.status === 401
}
