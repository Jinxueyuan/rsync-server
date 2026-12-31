import { useCallback, useEffect, useRef, useState } from 'react'
import {
  ApiError,
  api,
  DashboardResponse,
  formatBytes,
  formatTime,
  SessionDto,
  setSessionRevokedHandler,
  VaultDto,
} from './api'

function usePath() {
  const [path, setPath] = useState(window.location.pathname)
  useEffect(() => {
    const handler = () => setPath(window.location.pathname)
    window.addEventListener('popstate', handler)
    return () => window.removeEventListener('popstate', handler)
  }, [])
  const navigate = useCallback((to: string) => {
    window.history.pushState({}, '', to)
    setPath(to)
  }, [])
  return { path, navigate }
}

export default function App() {
  const { path, navigate } = usePath()
  const [authenticated, setAuthenticated] = useState<boolean | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    setSessionRevokedHandler(() => {
      setAuthenticated(false)
      navigate('/login')
    })
  }, [navigate])

  useEffect(() => {
    if (path === '/login' || path === '/register') {
      setAuthenticated(false)
      return
    }
    setError(null)
    api<DashboardResponse>('/dashboard/vaults')
      .then(() => { setAuthenticated(true); setError(null) })
      .catch((e: ApiError) => {
        if (e.status === 401) {
          setAuthenticated(false)
          navigate('/login')
        } else {
          setError(e.message)
        }
      })
  }, [path, navigate])

  if (error) {
    return (
      <div className="p-8 text-red-300">
        加载失败：{error}
        <button className="ml-4 rounded-lg bg-slate-800 px-3 py-1 text-sm text-slate-100" onClick={() => window.location.reload()}>
          重试
        </button>
      </div>
    )
  }
  if (authenticated === null) {
    return <div className="p-8 text-slate-400">正在验证会话…</div>
  }
  if (!authenticated) {
    return <AuthPage mode={path === '/register' ? 'register' : 'login'} navigate={navigate} onSuccess={() => {
      setAuthenticated(true)
      navigate('/dashboard')
    }} />
  }
  if (path.startsWith('/settings/sessions')) {
    return <SessionsPage navigate={navigate} />
  }
  return <DashboardPage navigate={navigate} />
}

declare global {
  interface Window {
    turnstile?: {
      render: (el: HTMLElement, opts: Record<string, unknown>) => string
      remove: (id: string) => void
      reset: (id?: string) => void
    }
  }
}

const TURNSTILE_SITE_KEY = import.meta.env.VITE_TURNSTILE_SITE_KEY as string | undefined

// Renders the Cloudflare Turnstile widget when VITE_TURNSTILE_SITE_KEY is set
// at build time. Without a site key (local development) it falls back to a
// manual token field, which only works when the worker runs with
// ALLOW_DEV_BYPASS=1 in .dev.vars.
function TurnstileField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!TURNSTILE_SITE_KEY || !ref.current) return
    let widgetId: string | undefined
    let cancelled = false
    const render = () => {
      if (cancelled || !ref.current || !window.turnstile) return
      widgetId = window.turnstile.render(ref.current, {
        sitekey: TURNSTILE_SITE_KEY,
        callback: (token: string) => onChange(token),
        'expired-callback': () => onChange(''),
        'error-callback': () => onChange(''),
      })
    }
    if (window.turnstile) {
      render()
    } else {
      const script = document.createElement('script')
      script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
      script.async = true
      script.onload = render
      document.head.appendChild(script)
    }
    return () => {
      cancelled = true
      if (widgetId && window.turnstile) window.turnstile.remove(widgetId)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  if (TURNSTILE_SITE_KEY) {
    return <div ref={ref} />
  }
  return (
    <div>
      <label className="text-xs text-slate-400">Turnstile Token（本地开发：任意非空值，需 ALLOW_DEV_BYPASS=1）</label>
      <input
        className="mt-1 w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm outline-none focus:border-emerald-400"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="dev"
      />
    </div>
  )
}

function AuthPage({
  mode,
  navigate,
  onSuccess,
}: {
  mode: 'login' | 'register'
  navigate: (to: string) => void
  onSuccess: () => void
}) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [turnstile, setTurnstile] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!turnstile) { setError('请先完成人机验证'); return }
    setBusy(true)
    setError(null)
    try {
      const deviceId = stableDeviceId()
      const deviceName = `${navigator.platform || 'Web'} Browser`
      await api(`/auth/${mode}`, {
        method: 'POST',
        body: JSON.stringify({
          email,
          password,
          turnstile_token: turnstile,
          device_id: deviceId,
          device_name: deviceName,
          platform: 'web',
        }),
      }, false)
      onSuccess()
    } catch (err) {
      setError((err as ApiError).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-6">
      <div className="w-full max-w-md rounded-2xl bg-slate-900/80 border border-slate-800 p-8 shadow-xl">
        <h1 className="text-3xl font-bold text-emerald-400">rsync</h1>
        <p className="mt-1 text-sm text-slate-400">零知识端到端加密 · Web 容量看板</p>
        <form className="mt-6 space-y-4" onSubmit={submit}>
          <div>
            <label className="text-xs text-slate-400">邮箱</label>
            <input
              className="mt-1 w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm outline-none focus:border-emerald-400"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              type="email"
              required
            />
          </div>
          <div>
            <label className="text-xs text-slate-400">登录密码（至少 12 位）</label>
            <input
              className="mt-1 w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm outline-none focus:border-emerald-400"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              type="password"
              required
            />
          </div>
          <TurnstileField value={turnstile} onChange={setTurnstile} />
          {error && <div className="text-sm text-red-400">{error}</div>}
          <button
            disabled={busy}
            className="w-full rounded-lg bg-emerald-400 py-2 font-semibold text-slate-950 hover:bg-emerald-300 disabled:opacity-50"
          >
            {busy ? '请稍候…' : mode === 'login' ? '登录' : '注册'}
          </button>
        </form>
        <div className="mt-4 text-center text-sm text-slate-400">
          {mode === 'login' ? (
            <button className="text-emerald-400 hover:underline" onClick={() => navigate('/register')}>没有账号？前往注册</button>
          ) : (
            <button className="text-emerald-400 hover:underline" onClick={() => navigate('/login')}>已有账号？前往登录</button>
          )}
        </div>
        <p className="mt-6 text-xs leading-relaxed text-slate-500">
          看板仅管理账号登录、设备会话与容量统计，全程不接触 E2EE 主口令，也不在线预览文件明文。
          新建加密 Vault 请使用 KMP 终端。
        </p>
      </div>
    </div>
  )
}

function DashboardPage({ navigate }: { navigate: (to: string) => void }) {
  const [data, setData] = useState<DashboardResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [busyVault, setBusyVault] = useState<string | null>(null)

  const loadingRef = useRef(false)
  const load = useCallback(async () => {
    if (loadingRef.current) return
    loadingRef.current = true
    try {
      const d = await api<DashboardResponse>('/dashboard/vaults')
      setData(d)
      setError(null)
    } catch (e) {
      setError((e as ApiError).message)
    } finally {
      loadingRef.current = false
    }
  }, [])

  useEffect(() => {
    load()
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') load()
    }, 15_000)
    return () => window.clearInterval(timer)
  }, [load])

  const logout = async () => {
    await api('/auth/logout', { method: 'POST', body: '{}' }).catch(() => undefined)
    navigate('/login')
  }

  if (!data) {
    return <div className="p-8 text-slate-400">{error ? `加载失败：${error}` : '加载中…'}</div>
  }
  const fraction = data.quota_bytes > 0 ? Math.min(1, data.total_used_bytes / data.quota_bytes) : 0
  const barColor = fraction >= 0.95 ? 'bg-red-500' : fraction >= 0.8 ? 'bg-yellow-400' : 'bg-emerald-400'

  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-800 bg-slate-900/70 px-6 py-4 flex items-center gap-4">
        <div className="text-xl font-bold text-emerald-400">rsync</div>
        <span className="text-sm text-slate-400">容量看板</span>
        <div className="ml-auto flex items-center gap-4 text-sm">
          <button className="text-slate-300 hover:text-white" onClick={() => navigate('/settings/sessions')}>设备会话</button>
          <button className="text-red-300 hover:text-red-200" onClick={logout}>退出登录</button>
        </div>
      </header>
      <main className="mx-auto max-w-5xl space-y-6 p-6">
        {error && <div className="rounded-lg bg-red-950/60 border border-red-800 p-3 text-sm text-red-300">{error}</div>}
        {notice && <div className="rounded-lg bg-emerald-950/60 border border-emerald-800 p-3 text-sm text-emerald-200">{notice}</div>}

        <section className="rounded-2xl bg-slate-900/80 border border-slate-800 p-6">
          <div className="flex items-baseline justify-between">
            <h2 className="font-semibold">总容量水位</h2>
            <span className="text-sm text-slate-400">{formatBytes(data.total_used_bytes)} / {formatBytes(data.quota_bytes)}</span>
          </div>
          <div className="mt-3 h-3 w-full rounded-full bg-slate-800 overflow-hidden">
            <div className={`h-full ${barColor}`} style={{ width: `${Math.max(1, fraction * 100)}%` }} />
          </div>
          <div className="mt-3 flex flex-wrap gap-5 text-xs text-slate-400">
            <span>当前占用 {formatBytes(data.total_current_bytes)}</span>
            <span>历史版本 {formatBytes(data.total_history_bytes)}</span>
            <span>回收中 {formatBytes(data.total_reclaiming_bytes)}</span>
            {fraction >= 0.8 && <span className={fraction >= 0.95 ? 'text-red-400' : 'text-yellow-300'}>{fraction >= 0.95 ? '容量即将耗尽，请清理历史版本' : '容量已超过 80%，建议清理历史版本'}</span>}
          </div>
        </section>

        <h2 className="text-lg font-semibold">分 Vault 统计</h2>
        {data.vaults.length === 0 && <div className="text-sm text-slate-400">暂无 Vault，请在 KMP 终端创建首个加密 Vault。</div>}
        {data.vaults.map((vault) => (
          <VaultCard
            key={vault.id}
            vault={vault}
            busy={busyVault === vault.id}
            setBusy={(b) => setBusyVault(b ? vault.id : null)}
            setNotice={setNotice}
            onChanged={load}
          />
        ))}
      </main>
    </div>
  )
}

function VaultCard({
  vault,
  busy,
  setBusy,
  setNotice,
  onChanged,
}: {
  vault: VaultDto
  busy: boolean
  setBusy: (b: boolean) => void
  setNotice: (msg: string | null) => void
  onChanged: () => Promise<void>
}) {
  const [retention, setRetention] = useState(String(vault.retention_days))
  const [maxVersions, setMaxVersions] = useState(String(vault.max_versions))
  const [policyDirty, setPolicyDirty] = useState(false)
  useEffect(() => {
    if (!policyDirty) {
      setRetention(String(vault.retention_days))
      setMaxVersions(String(vault.max_versions))
    }
  }, [vault.retention_days, vault.max_versions, policyDirty])
  const [purgeStatus, setPurgeStatus] = useState<string | null>(null)

  const total = Math.max(1, vault.used_bytes)
  const currentPct = (vault.current_bytes / total) * 100
  const historyPct = (vault.history_bytes / total) * 100
  const reclaimPct = (vault.reclaiming_bytes / total) * 100

  const savePolicy = async () => {
    setBusy(true)
    try {
      await api(`/vaults/${vault.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ retention_days: Number(retention), max_versions: Number(maxVersions) }),
      })
      setNotice(`已更新 ${vault.name} 的保留策略`)
      setPolicyDirty(false)
      await onChanged()
    } catch (e) {
      setNotice(`更新失败：${(e as ApiError).message}`)
    } finally {
      setBusy(false)
    }
  }

  const purge = async (dryRun: boolean) => {
    setBusy(true)
    try {
      if (dryRun) {
        const est = await api<{ deleted_versions: number; reclaimable_bytes: number }>(`/vaults/${vault.id}/history/purge`, {
          method: 'POST',
          body: JSON.stringify({ mode: 'all_history', dry_run: true }),
        })
        const confirm = window.confirm(`将清理 ${est.deleted_versions} 个历史版本，预计释放 ${formatBytes(est.reclaimable_bytes)}，确认继续？`)
        if (!confirm) return
      }
      const resp = await api<{ deleted_versions: number; reclaimable_bytes: number; status: string }>(`/vaults/${vault.id}/history/purge`, {
        method: 'POST',
        body: JSON.stringify({ mode: 'all_history', dry_run: false }),
      })
      setNotice(`已调度清理 ${resp.deleted_versions} 个历史版本，预计释放 ${formatBytes(resp.reclaimable_bytes)}`)
      const poll = async () => {
        const status = await api<{ pending_orphan_blobs: number; reclaiming_bytes: number; status: string }>(`/vaults/${vault.id}/history/purge-status`)
        setPurgeStatus(`GC ${status.status} · 待回收块 ${status.pending_orphan_blobs} · ${formatBytes(status.reclaiming_bytes)}`)
        if (status.status === 'running') window.setTimeout(poll, 3000)
        else await onChanged()
      }
      window.setTimeout(poll, 1000)
    } catch (e) {
      setNotice(`清理失败：${(e as ApiError).message}`)
    } finally {
      setBusy(false)
    }
  }

  const removeVault = async () => {
    if (!window.confirm(`确认删除 Vault「${vault.name}」？后台将分批清理其全部密文块。`)) return
    setBusy(true)
    try {
      await api(`/vaults/${vault.id}`, { method: 'DELETE' })
      setNotice(`已删除 Vault：${vault.name}`)
      await onChanged()
    } catch (e) {
      setNotice(`删除失败：${(e as ApiError).message}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="rounded-2xl bg-slate-900/80 border border-slate-800 p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold">{vault.name}</h3>
          <div className="text-xs text-slate-400">{vault.id} · key v{vault.key_version} · {vault.file_count} 文件 / {vault.version_count} 版本</div>
        </div>
        <div className="text-right text-sm">
          <div className="font-semibold">{formatBytes(vault.used_bytes)}</div>
          <div className="text-xs text-slate-400">最近同步 {formatTime(vault.last_synced_at)}</div>
        </div>
      </div>

      <div className="mt-4 h-3 w-full rounded-full bg-slate-800 overflow-hidden flex">
        <div className="bg-emerald-400 h-full" style={{ width: `${currentPct}%` }} title="当前文件占用" />
        <div className="bg-sky-400 h-full" style={{ width: `${historyPct}%` }} title="历史版本占用" />
        <div className="bg-amber-400 h-full" style={{ width: `${reclaimPct}%` }} title="回收中" />
      </div>
      <div className="mt-2 flex flex-wrap gap-4 text-xs text-slate-400">
        <span><span className="inline-block w-2 h-2 rounded-full bg-emerald-400 mr-1" />当前 {formatBytes(vault.current_bytes)}</span>
        <span><span className="inline-block w-2 h-2 rounded-full bg-sky-400 mr-1" />历史 {formatBytes(vault.history_bytes)}</span>
        <span><span className="inline-block w-2 h-2 rounded-full bg-amber-400 mr-1" />回收中 {formatBytes(vault.reclaiming_bytes)}</span>
      </div>

      <div className="mt-4 flex flex-wrap items-end gap-3">
        <label className="text-xs text-slate-400">
          保留天数
          <input
            className="mt-1 block w-24 rounded-lg bg-slate-800 border border-slate-700 px-2 py-1 text-sm text-slate-100"
            value={retention}
            onChange={(e) => { setRetention(e.target.value.replace(/\D/g, '')); setPolicyDirty(true) }}
          />
        </label>
        <label className="text-xs text-slate-400">
          最大版本数
          <input
            className="mt-1 block w-24 rounded-lg bg-slate-800 border border-slate-700 px-2 py-1 text-sm text-slate-100"
            value={maxVersions}
            onChange={(e) => { setMaxVersions(e.target.value.replace(/\D/g, '')); setPolicyDirty(true) }}
          />
        </label>
        <button disabled={busy} onClick={savePolicy} className="rounded-lg border border-slate-600 px-3 py-1.5 text-sm hover:border-emerald-400 disabled:opacity-50">保存策略</button>
        <button disabled={busy} onClick={() => purge(true)} className="rounded-lg border border-slate-600 px-3 py-1.5 text-sm hover:border-emerald-400 disabled:opacity-50">预估并清理历史</button>
        <button disabled={busy} onClick={removeVault} className="ml-auto rounded-lg border border-red-800 px-3 py-1.5 text-sm text-red-300 hover:bg-red-950/40 disabled:opacity-50">删除 Vault</button>
      </div>
      {purgeStatus && <div className="mt-3 text-xs text-amber-300">{purgeStatus}</div>}
    </section>
  )
}

function SessionsPage({ navigate }: { navigate: (to: string) => void }) {
  const [sessions, setSessions] = useState<SessionDto[]>([])
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const resp = await api<{ sessions: SessionDto[] }>('/auth/sessions')
      setSessions(resp.sessions)
      setError(null)
    } catch (e) {
      setError((e as ApiError).message)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const revoke = async (session: SessionDto) => {
    try {
      await api(`/auth/sessions/${session.id}`, { method: 'DELETE' })
      setNotice(`已吊销 ${session.device_name} 的会话`)
      await load()
    } catch (e) {
      setError((e as ApiError).message)
    }
  }

  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-800 bg-slate-900/70 px-6 py-4 flex items-center gap-4">
        <button className="text-sm text-emerald-400 hover:underline" onClick={() => navigate('/dashboard')}>← 返回容量看板</button>
        <span className="text-sm text-slate-400">设备会话管理</span>
      </header>
      <main className="mx-auto max-w-3xl space-y-4 p-6">
        {error && <div className="rounded-lg bg-red-950/60 border border-red-800 p-3 text-sm text-red-300">{error}</div>}
        {notice && <div className="rounded-lg bg-emerald-950/60 border border-emerald-800 p-3 text-sm text-emerald-200">{notice}</div>}
        {sessions.map((s) => (
          <div key={s.id} className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 flex items-center gap-4">
            <div className="flex-1">
              <div className="flex items-center gap-2">
                <span className="font-medium">{s.device_name}</span>
                <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-emerald-300">{s.platform}</span>
                {s.is_current && <span className="rounded bg-sky-900 px-2 py-0.5 text-xs text-sky-300">当前设备</span>}
              </div>
              <div className="mt-1 text-xs text-slate-400">
                {s.id} · {s.device_id} · 最近活跃 {new Date(s.last_active_at).toLocaleString('zh-CN', { hour12: false })}
              </div>
            </div>
            {!s.is_current && (
              <button
                onClick={() => revoke(s)}
                className="rounded-lg border border-red-800 px-3 py-1.5 text-sm text-red-300 hover:bg-red-950/40"
              >
                吊销会话
              </button>
            )}
          </div>
        ))}
        {sessions.length === 0 && !error && <div className="text-sm text-slate-400">暂无活跃会话</div>}
      </main>
    </div>
  )
}

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
function randomUlid() {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  let out = ''
  for (let i = 0; i < 26; i++) {
    out += CROCKFORD[bytes[i % 16] & 31]
  }
  return out
}

// One stable device identity per browser, so re-login does not pile up a new
// "device" session every time.
function stableDeviceId(): string {
  const KEY = 'rsync-device-id'
  try {
    const existing = window.localStorage.getItem(KEY)
    if (existing && /^dev_[0-9A-HJKMNP-TV-Z]{26}$/.test(existing)) return existing
    const fresh = 'dev_' + randomUlid()
    window.localStorage.setItem(KEY, fresh)
    return fresh
  } catch {
    return 'dev_' + randomUlid()
  }
}
