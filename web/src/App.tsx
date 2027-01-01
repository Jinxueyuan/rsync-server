import { lazy, Suspense, useCallback, useEffect, useState } from 'react'
import { ApiError, api, DashboardResponse, setSessionRevokedHandler } from './api'
const AuthPage = lazy(() => import('./pages/AuthPage').then((m) => ({ default: m.AuthPage })))
const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage }))
)
const VerifyEmailPage = lazy(() =>
  import('./pages/EmailPages').then((m) => ({ default: m.VerifyEmailPage }))
)
const ResetPasswordPage = lazy(() =>
  import('./pages/EmailPages').then((m) => ({ default: m.ResetPasswordPage }))
)
const ForgotPasswordPage = lazy(() =>
  import('./pages/EmailPages').then((m) => ({ default: m.ForgotPasswordPage }))
)
const ResendVerificationPage = lazy(() =>
  import('./pages/EmailPages').then((m) => ({ default: m.ResendVerificationPage }))
)
const SessionsPage = lazy(() =>
  import('./pages/SessionsPage').then((m) => ({ default: m.SessionsPage }))
)
const AdminPage = lazy(() =>
  import('./pages/AdminPage').then((m) => ({ default: m.AdminPage }))
)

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
    if (path === '/verify-email' || path === '/reset-password' || path === '/forgot-password' || path === '/resend-verification' || path === '/admin') {
      setAuthenticated(false)
      return
    }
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
  if (path === '/admin') {
    return (
      <Suspense fallback={<div className="p-8 text-slate-400">加载中…</div>}>
        <AdminPage navigate={navigate} />
      </Suspense>
    )
  }
  if (path === '/verify-email' || path === '/reset-password' || path === '/forgot-password' || path === '/resend-verification') {
    return (
      <Suspense fallback={<div className="p-8 text-slate-400">加载中…</div>}>
        {path === '/verify-email' && <VerifyEmailPage navigate={navigate} />}
        {path === '/reset-password' && <ResetPasswordPage navigate={navigate} />}
        {path === '/forgot-password' && <ForgotPasswordPage navigate={navigate} />}
        {path === '/resend-verification' && <ResendVerificationPage navigate={navigate} />}
      </Suspense>
    )
  }
  if (!authenticated) {
    return (
      <Suspense fallback={<div className="p-8 text-slate-400">加载中…</div>}>
        <AuthPage mode={path === '/register' ? 'register' : 'login'} navigate={navigate} onSuccess={() => {
          setAuthenticated(true)
          navigate('/dashboard')
        }} />
      </Suspense>
    )
  }
  if (path.startsWith('/settings/sessions')) {
    return (
      <Suspense fallback={<div className="p-8 text-slate-400">加载中…</div>}>
        <SessionsPage navigate={navigate} />
      </Suspense>
    )
  }
  return (
    <Suspense fallback={<div className="p-8 text-slate-400">加载中…</div>}>
      <DashboardPage navigate={navigate} />
    </Suspense>
  )
}

