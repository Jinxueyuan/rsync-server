import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, api, DashboardResponse, formatBytes, formatTime, VaultDto } from '../api'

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

