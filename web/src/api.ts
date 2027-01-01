export interface ApiErrorBody {
  error: { code: string; message: string; details?: Record<string, unknown> }
}

export class ApiError extends Error {
  status: number
  code: string
  details?: Record<string, unknown>

  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message)
    this.status = status
    this.code = code
    this.details = details
  }
}

let onSessionRevoked: (() => void) | null = null
export function setSessionRevokedHandler(handler: () => void) {
  onSessionRevoked = handler
}

async function rawRequest(path: string, init: RequestInit = {}): Promise<Response> {
  const headers: Record<string, string> = { ...(init.headers as Record<string, string> | undefined) }
  if (init.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json'
  return fetch('/api/v1' + path, {
    ...init,
    headers,
    credentials: 'include',
  })
}

// Single-flight refresh: concurrent 401s must share one /auth/refresh call.
// Refresh tokens rotate, so parallel refreshes with the same cookie would
// look like token replay and revoke the session.
let refreshInFlight: Promise<boolean> | null = null

function refreshSession(): Promise<boolean> {
  if (!refreshInFlight) {
    refreshInFlight = (async () => {
      try {
        const refreshed = await rawRequest('/auth/refresh', { method: 'POST', body: '{}' })
        if (refreshed.ok) return true
        let err: ApiErrorBody | null = null
        try {
          err = await refreshed.json()
        } catch {
          // ignore
        }
        if (err?.error.code === 'session_revoked') onSessionRevoked?.()
        return false
      } catch {
        return false
      } finally {
        refreshInFlight = null
      }
    })()
  }
  return refreshInFlight
}

const NO_REFRESH_PATHS = ['/auth/login', '/auth/register', '/auth/refresh', '/auth/logout']

// ETag cache for GETs (dashboard polling): unchanged payloads come back as
// 304 with no body and reuse the cached parse.
const etagCache = new Map<string, { etag: string; body: unknown }>()

/** Drop cached ETags on logout/account switch so a different account never
 * revalidates against the previous account's payload. */
export function clearEtagCache() {
  etagCache.clear()
}

export async function api<T>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
  const isGet = !init.method || init.method === 'GET'
  const cached = isGet ? etagCache.get(path) : undefined
  if (cached) {
    init = { ...init, headers: { ...(init.headers as Record<string, string> | undefined), 'If-None-Match': cached.etag } }
  }
  let resp = await rawRequest(path, init)
  if (resp.status === 401 && retry && !NO_REFRESH_PATHS.includes(path)) {
    if (await refreshSession()) {
      resp = await rawRequest(path, init)
    } else {
      throw new ApiError(401, 'session_revoked', '会话已失效')
    }
  }
  if (!resp.ok) {
    let parsed: ApiErrorBody | null = null
    try {
      parsed = await resp.json()
    } catch {
      // ignore
    }
    if (
      resp.status === 403 &&
      parsed?.error.code === 'step_up_required' &&
      retry &&
      !NO_REFRESH_PATHS.includes(path)
    ) {
      if (await refreshSession()) {
        return api<T>(path, init, false)
      }
    }
    const err = new ApiError(
      resp.status,
      parsed?.error.code ?? `http_${resp.status}`,
      parsed?.error.message ?? resp.statusText,
      parsed?.error.details
    )
    if (err.code === 'session_revoked') onSessionRevoked?.()
    throw err
  }
  if (resp.status === 304 && cached) return cached.body as T
  if (resp.status === 204) return undefined as T
  const text = await resp.text()
  const body = (text ? JSON.parse(text) : undefined) as T
  const etag = resp.headers.get('ETag')
  if (isGet && etag) etagCache.set(path, { etag, body })
  return body
}

export interface UserDto {
  id: string
  email: string
  quota_bytes: number
}

export interface VaultDto {
  id: string
  name: string
  key_version: number
  used_bytes: number
  current_bytes: number
  history_bytes: number
  reclaiming_bytes: number
  file_count: number
  version_count: number
  retention_days: number
  max_versions: number
  last_synced_at: number | null
  created_at: number
}

export interface DashboardResponse {
  total_used_bytes: number
  total_current_bytes: number
  total_history_bytes: number
  total_reclaiming_bytes: number
  quota_bytes: number
  vaults: VaultDto[]
}

export interface SessionDto {
  id: string
  device_id: string
  device_name: string
  platform: string
  last_active_at: number
  created_at: number
  is_current: boolean
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${bytes} B`
}

export function formatTime(ms: number | null): string {
  if (!ms) return '尚未同步'
  return new Date(ms).toLocaleString('zh-CN', { hour12: false })
}
