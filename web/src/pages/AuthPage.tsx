import { useEffect, useRef, useState } from 'react'
import { ApiError, api } from '../api'
import { stableDeviceId } from '../lib/device'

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
export function TurnstileField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const ref = useRef<HTMLDivElement>(null)
  const [siteKey, setSiteKey] = useState<string | null | undefined>(TURNSTILE_SITE_KEY)
  useEffect(() => {
    if (TURNSTILE_SITE_KEY) return
    api<{ turnstile_site_key?: string | null }>('/config', undefined, false)
      .then((c) => setSiteKey(c?.turnstile_site_key ?? null))
      .catch(() => setSiteKey(null))
  }, [])
  useEffect(() => {
    if (!siteKey || !ref.current) return
    let widgetId: string | undefined
    let cancelled = false
    const render = () => {
      if (cancelled || !ref.current || !window.turnstile) return
      widgetId = window.turnstile.render(ref.current, {
        sitekey: siteKey,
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
  }, [siteKey])
  if (siteKey === undefined) {
    return <div className="text-xs text-slate-400">正在加载人机验证…</div>
  }
  if (siteKey) {
    return <div ref={ref} />
  }
  if (!import.meta.env.DEV) {
    // Production build without a site key: fail visibly instead of offering
    // a manual-token fallback that invites enabling ALLOW_DEV_BYPASS.
    return (
      <div className="text-xs text-red-400">
        人机验证未配置（构建时缺少 VITE_TURNSTILE_SITE_KEY），无法登录。
      </div>
    )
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

export function AuthPage({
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
  const [registrationEnabled, setRegistrationEnabled] = useState(true)
  useEffect(() => {
    api<{ registration_enabled?: boolean }>('/config', undefined, false)
      .then((c) => setRegistrationEnabled(c?.registration_enabled !== false))
      .catch(() => undefined)
  }, [])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!turnstile) { setError('请先完成人机验证'); return }
    setBusy(true)
    setError(null)
    try {
      const deviceId = stableDeviceId()
      const deviceName = `${navigator.platform || 'Web'} Browser`
      const resp = await api<{ status?: string }>(`/auth/${mode}`, {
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
      if (resp?.status === 'verification_required') {
        setError('注册成功，验证邮件已发送，请查收邮箱完成验证后再登录。')
        return
      }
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
        <div className="flex items-center gap-3">
          <img src="/favicon.svg" alt="rsync logo" className="h-11 w-11 rounded-xl" />
          <h1 className="text-3xl font-bold text-emerald-400">rsync</h1>
        </div>
        <p className="mt-1 text-sm text-slate-400">零知识端到端加密 · Web 容量看板</p>
        {mode === 'register' && !registrationEnabled ? (
          <p className="mt-6 text-sm text-slate-400">本站已关闭注册。</p>
        ) : (
        <form className="mt-6 space-y-4" onSubmit={submit}>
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
          <div>
            <label className="text-xs text-slate-400">登录密码（至少 12 位）</label>
            <input
              className="mt-1 w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm outline-none focus:border-emerald-400"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              type="password"
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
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
        )}
        <div className="mt-4 text-center text-sm text-slate-400">
          {mode === 'login' ? (
            <>
              {registrationEnabled && (
                <>
                  <button className="text-emerald-400 hover:underline" onClick={() => navigate('/register')}>没有账号？前往注册</button>
                  <span className="mx-2 text-slate-600">·</span>
                </>
              )}
              <button className="text-emerald-400 hover:underline" onClick={() => navigate('/forgot-password')}>忘记密码</button>
              <span className="mx-2 text-slate-600">·</span>
              <button className="text-emerald-400 hover:underline" onClick={() => navigate('/resend-verification')}>重发验证邮件</button>
            </>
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

