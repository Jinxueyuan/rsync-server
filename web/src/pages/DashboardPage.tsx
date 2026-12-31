import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, api, clearEtagCache, DashboardResponse, formatBytes } from '../api'
import { VaultCard } from '../components/VaultCard'

export function DashboardPage({ navigate }: { navigate: (to: string) => void }) {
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
    clearEtagCache()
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

