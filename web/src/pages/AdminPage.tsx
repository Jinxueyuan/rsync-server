import { useCallback, useState } from 'react'

interface AdminStats {
  users: number
  vaults_active: number
  vaults_deleted: number
  sessions_active: number
  used_bytes_total: number
}

interface AdminUser {
  id: string
  email: string
  quota_bytes: number
  used_bytes: number
  email_verified: boolean
  disabled: boolean
  created_at: number
}

function fmtBytes(n: number): string {
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(2)} GiB`
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(1)} MiB`
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${n} B`
}

// Admin console gated by the deployer's ADMIN_TOKEN. The token lives only
// in this tab's memory (never localStorage) and is sent as a Bearer header
// to /api/v1/admin/*; the server returns 404 when admin is disabled.
export function AdminPage({ navigate }: { navigate: (to: string) => void }) {
  const [token, setToken] = useState('')
  const [stats, setStats] = useState<AdminStats | null>(null)
  const [users, setUsers] = useState<AdminUser[]>([])
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [quotaEdits, setQuotaEdits] = useState<Record<string, string>>({})

  const call = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T> => {
      const resp = await fetch(`/api/v1/admin${path}`, {
        ...init,
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          ...(init?.headers ?? {}),
        },
      })
      const data = (await resp.json().catch(() => null)) as
        | (T & { error?: { message?: string } })
        | null
      if (!resp.ok) {
        throw new Error(
          resp.status === 404
            ? '管理员模式未启用（未设置 ADMIN_TOKEN）'
            : data?.error?.message ?? `请求失败 (${resp.status})`,
        )
      }
      return data as T
    },
    [token],
  )

  const load = useCallback(async () => {
    setBusy(true)
    setError(null)
    try {
      const [s, u] = await Promise.all([
        call<AdminStats>('/stats'),
        call<{ users: AdminUser[] }>('/users'),
      ])
      setStats(s)
      setUsers(u.users)
    } catch (err) {
      setError(err instanceof Error ? err.message : '加载失败')
      setStats(null)
      setUsers([])
    } finally {
      setBusy(false)
    }
  }, [call])

  const patchUser = async (user: AdminUser, body: Record<string, unknown>) => {
    setBusy(true)
    setError(null)
    try {
      await call(`/users/${user.id}`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      })
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : '操作失败')
      setBusy(false)
    }
  }

  const downloadExport = async () => {
    setBusy(true)
    setError(null)
    try {
      const data = await call<unknown>('/export')
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: 'application/json',
      })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `rsync-admin-export-${new Date().toISOString().slice(0, 10)}.json`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError(err instanceof Error ? err.message : '导出失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto max-w-4xl p-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-emerald-400">管理员</h1>
        <button
          className="text-sm text-slate-400 hover:underline"
          onClick={() => navigate('/login')}
        >
          返回登录
        </button>
      </div>

      <form
        className="mt-6 flex gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void load()
        }}
      >
        <input
          className="flex-1 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm outline-none focus:border-emerald-400"
          type="password"
          autoComplete="off"
          placeholder="ADMIN_TOKEN"
          value={token}
          onChange={(e) => setToken(e.target.value)}
        />
        <button
          disabled={busy || !token}
          className="rounded-lg bg-emerald-400 px-4 py-2 font-semibold text-slate-950 hover:bg-emerald-300 disabled:opacity-50"
        >
          {busy ? '请稍候…' : '连接'}
        </button>
        {stats && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void downloadExport()}
            className="rounded-lg bg-slate-800 px-4 py-2 text-sm text-slate-100 hover:bg-slate-700 disabled:opacity-50"
          >
            导出备份
          </button>
        )}
      </form>
      {error && <p className="mt-4 text-sm text-red-300">{error}</p>}

      {stats && (
        <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-5">
          {[
            ['用户', String(stats.users)],
            ['活跃 Vault', String(stats.vaults_active)],
            ['已删 Vault', String(stats.vaults_deleted)],
            ['活跃会话', String(stats.sessions_active)],
            ['总用量', fmtBytes(stats.used_bytes_total)],
          ].map(([label, value]) => (
            <div
              key={label}
              className="rounded-xl border border-slate-800 bg-slate-900/80 p-4"
            >
              <div className="text-xs text-slate-400">{label}</div>
              <div className="mt-1 text-xl font-semibold">{value}</div>
            </div>
          ))}
        </div>
      )}

      {users.length > 0 && (
        <div className="mt-6 overflow-x-auto rounded-xl border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">邮箱</th>
                <th className="px-4 py-3 font-medium">用量 / 配额</th>
                <th className="px-4 py-3 font-medium">状态</th>
                <th className="px-4 py-3 font-medium">配额 (GiB)</th>
                <th className="px-4 py-3 font-medium">操作</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id} className="border-t border-slate-800">
                  <td className="px-4 py-3">{u.email}</td>
                  <td className="px-4 py-3 text-slate-300">
                    {fmtBytes(u.used_bytes)} / {fmtBytes(u.quota_bytes)}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {u.disabled ? '已禁用' : u.email_verified ? '已验证' : '未验证'}
                  </td>
                  <td className="px-4 py-3">
                    <input
                      className="w-20 rounded-lg border border-slate-700 bg-slate-800 px-2 py-1 text-sm outline-none focus:border-emerald-400"
                      type="number"
                      min="0"
                      step="0.5"
                      value={
                        quotaEdits[u.id] ??
                        String(Math.round((u.quota_bytes / 1024 ** 3) * 10) / 10)
                      }
                      onChange={(e) =>
                        setQuotaEdits((prev) => ({ ...prev, [u.id]: e.target.value }))
                      }
                    />
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex gap-2">
                      <button
                        disabled={busy}
                        className="rounded-lg bg-slate-800 px-3 py-1 text-xs text-slate-100 hover:bg-slate-700 disabled:opacity-50"
                        onClick={() => {
                          const gib = Number(quotaEdits[u.id])
                          if (Number.isFinite(gib) && gib >= 0) {
                            void patchUser(u, {
                              quota_bytes: Math.round(gib * 1024 ** 3),
                            })
                          }
                        }}
                      >
                        改配额
                      </button>
                      <button
                        disabled={busy}
                        className="rounded-lg bg-slate-800 px-3 py-1 text-xs text-slate-100 hover:bg-slate-700 disabled:opacity-50"
                        onClick={() => void patchUser(u, { disabled: !u.disabled })}
                      >
                        {u.disabled ? '启用' : '禁用'}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
