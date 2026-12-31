import { useCallback, useEffect, useState } from 'react'
import { ApiError, api, formatTime, SessionDto } from '../api'

export function SessionsPage({ navigate }: { navigate: (to: string) => void }) {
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

