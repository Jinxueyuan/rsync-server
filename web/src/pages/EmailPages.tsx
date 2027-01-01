import { useEffect, useState } from 'react'
import { ApiError, api } from '../api'
import { TurnstileField } from './AuthPage'

function tokenFromUrl(): string {
  return new URLSearchParams(window.location.search).get('token') ?? ''
}

function Shell({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="min-h-screen flex items-center justify-center p-6">
      <div className="w-full max-w-md rounded-2xl bg-slate-900/80 border border-slate-800 p-8 shadow-xl">
        <h1 className="text-3xl font-bold text-emerald-400">rsync</h1>
        <p className="mt-1 text-sm text-slate-400">{title}</p>
        <div className="mt-6 space-y-4">{children}</div>
      </div>
    </div>
  )
}

export function VerifyEmailPage({ navigate }: { navigate: (to: string) => void }) {
  const [state, setState] = useState<'working' | 'done' | 'failed'>('working')
  const [message, setMessage] = useState('')
  useEffect(() => {
    api('/auth/verify-email', {
      method: 'POST',
      body: JSON.stringify({ token: tokenFromUrl() }),
    }, false)
      .then(() => setState('done'))
      .catch((err: ApiError) => {
        setState('failed')
        setMessage(err.message)
      })
  }, [])
  return (
    <Shell title="邮箱验证">
      {state === 'working' && <p className="text-sm text-slate-300">正在验证…</p>}
      {state === 'done' && <p className="text-sm text-emerald-300">邮箱已验证，可以登录了。</p>}
      {state === 'failed' && <p className="text-sm text-red-300">验证失败：{message}</p>}
      <button
        className="w-full rounded-lg bg-emerald-400 py-2 font-semibold text-slate-950 hover:bg-emerald-300"
        onClick={() => navigate('/login')}
      >
        前往登录
      </button>
    </Shell>
  )
}

export function ResetPasswordPage({ navigate }: { navigate: (to: string) => void }) {
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api('/auth/reset-password', {
        method: 'POST',
        body: JSON.stringify({ token: tokenFromUrl(), password }),
      }, false)
      setDone(true)
    } catch (err) {
      setError((err as ApiError).message)
    } finally {
      setBusy(false)
    }
  }
  if (done) {
    return (
      <Shell title="重置登录密码">
        <p className="text-sm text-emerald-300">密码已重置，全部设备会话已吊销，请重新登录。</p>
        <button
          className="w-full rounded-lg bg-emerald-400 py-2 font-semibold text-slate-950 hover:bg-emerald-300"
          onClick={() => navigate('/login')}
        >
          前往登录
        </button>
      </Shell>
    )
  }
  return (
    <Shell title="重置登录密码（不影响 E2EE 主口令）">
      <form className="space-y-4" onSubmit={submit}>
        <div>
          <label className="text-xs text-slate-400">新登录密码（至少 12 位）</label>
          <input
            className="mt-1 w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm outline-none focus:border-emerald-400"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            type="password"
            autoComplete="new-password"
            required
          />
        </div>
        {error && <div className="text-sm text-red-400">{error}</div>}
        <button
          disabled={busy}
          className="w-full rounded-lg bg-emerald-400 py-2 font-semibold text-slate-950 hover:bg-emerald-300 disabled:opacity-50"
        >
          {busy ? '请稍候…' : '重置密码'}
        </button>
      </form>
    </Shell>
  )
}

export function ForgotPasswordPage({ navigate }: { navigate: (to: string) => void }) {
  const [email, setEmail] = useState('')
  const [turnstile, setTurnstile] = useState('')
  const [busy, setBusy] = useState(false)
  const [sent, setSent] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api('/auth/forgot-password', {
        method: 'POST',
        body: JSON.stringify({ email, turnstile_token: turnstile }),
      }, false)
      setSent(true)
    } catch (err) {
      // Surface Turnstile/rate-limit failures instead of pretending the
      // mail was sent; the generic success text only covers unknown
      // emails, which the server already hides behind a 200.
      setError(err instanceof ApiError ? err.message : '发送失败，请稍后重试')
      setTurnstile('')
    } finally {
      setBusy(false)
    }
  }
  return (
    <Shell title="找回登录密码">
      {sent ? (
        <>
          <p className="text-sm text-emerald-300">
            如果该邮箱已注册，重置链接已发送，请查收邮件（1 小时内有效）。
          </p>
          <button
            className="w-full rounded-lg bg-emerald-400 py-2 font-semibold text-slate-950 hover:bg-emerald-300"
            onClick={() => navigate('/login')}
          >
            返回登录
          </button>
        </>
      ) : (
        <form className="space-y-4" onSubmit={submit}>
          <div>
            <label className="text-xs text-slate-400">邮箱</label>
            <input
              className="mt-1 w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm outline-none focus:border-emerald-400"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              type="email"
              autoComplete="email"
              required
            />
          </div>
          <TurnstileField value={turnstile} onChange={setTurnstile} />
          {error && <p className="text-sm text-red-300">{error}</p>}
          <button
            disabled={busy}
            className="w-full rounded-lg bg-emerald-400 py-2 font-semibold text-slate-950 hover:bg-emerald-300 disabled:opacity-50"
          >
            {busy ? '请稍候…' : '发送重置链接'}
          </button>
        </form>
      )}
    </Shell>
  )
}

export function ResendVerificationPage({ navigate }: { navigate: (to: string) => void }) {
  const [email, setEmail] = useState('')
  const [busy, setBusy] = useState(false)
  const [sent, setSent] = useState(false)
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    try {
      await api('/auth/resend-verification', {
        method: 'POST',
        body: JSON.stringify({ email }),
      }, false).catch(() => undefined)
      setSent(true)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Shell title="重发验证邮件">
      {sent ? (
        <>
          <p className="text-sm text-emerald-300">
            如果该邮箱已注册且尚未验证，验证链接已发送，请查收邮件（24 小时内有效，留意垃圾邮件箱）。
          </p>
          <button
            className="w-full rounded-lg bg-emerald-400 py-2 font-semibold text-slate-950 hover:bg-emerald-300"
            onClick={() => navigate('/login')}
          >
            返回登录
          </button>
        </>
      ) : (
        <form className="space-y-4" onSubmit={submit}>
          <div>
            <label className="text-xs text-slate-400">邮箱</label>
            <input
              className="mt-1 w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm outline-none focus:border-emerald-400"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              type="email"
              autoComplete="email"
              required
            />
          </div>
          <button
            disabled={busy}
            className="w-full rounded-lg bg-emerald-400 py-2 font-semibold text-slate-950 hover:bg-emerald-300 disabled:opacity-50"
          >
            {busy ? '请稍候…' : '发送验证邮件'}
          </button>
        </form>
      )}
    </Shell>
  )
}
