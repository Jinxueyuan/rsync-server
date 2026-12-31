import { useCallback, useEffect, useState } from 'react'
import { ApiError, api, DashboardResponse, setSessionRevokedHandler } from './api'
import { AuthPage } from './pages/AuthPage'
import { DashboardPage } from './pages/DashboardPage'
import { SessionsPage } from './pages/SessionsPage'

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

