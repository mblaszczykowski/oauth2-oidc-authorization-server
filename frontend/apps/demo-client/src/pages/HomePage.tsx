import { useEffect, useRef, useState } from 'react'
import { SessionGeneration } from '@oauth-server/shared/sessionGeneration'
import { preserveAccessOnlySession } from '@oauth-server/shared/oauth'
import { useTickingClock } from '@oauth-server/shared/useTickingClock'
import {
  AUTH_SERVER,
  buildAuthorizeUrl,
  fetchUserInfo,
  OAuthApiError,
  refreshTokens,
  revokeSession,
  type TokenSet,
  type UserInfo,
} from '../lib/oauth'
import {
  clearTokens,
  loadPreviousRefreshToken,
  loadTokens,
  saveTokens,
  stashPreviousRefreshToken,
  storage,
} from '../lib/storage'
import { decodeJwt } from '../lib/jwt'
type LogEntry = {
  at: string
  kind: 'info' | 'success' | 'error' | 'danger'
  text: string
}
export function HomePage() {
  const [tokens, setTokens] = useState<TokenSet | null>(() => loadTokens())
  const [profile, setProfile] = useState<{ token: string; info?: UserInfo; error?: string } | null>(null)
  const [status, setStatus] = useState<string | null>(null)
  const generation = useRef(new SessionGeneration())
  const operation = useRef(false)
  const [busy, setBusy] = useState(false)
  const [log, setLog] = useState<LogEntry[]>([])
  const appendLog = (kind: LogEntry['kind'], text: string) =>
    setLog((prev) => [{ at: new Date().toLocaleTimeString('en-US'), kind, text }, ...prev].slice(0, 12))
  useEffect(() => {
    if (!tokens) return
    let cancelled = false
    const subject = tokens.id_token ? decodeJwt(tokens.id_token)?.payload.sub : null
    if (typeof subject !== 'string') return
    fetchUserInfo(tokens.access_token, subject)
      .then((info) => {
        if (!cancelled) setProfile({ token: tokens.access_token, info })
      })
      .catch((e: unknown) => {
        if (!cancelled) {
          setProfile({
            token: tokens.access_token,
            error: e instanceof OAuthApiError ? `${e.code}: ${e.message}` : String(e),
          })
        }
      })
    return () => {
      cancelled = true
    }
  }, [tokens])
  async function handleLogin() {
    if (operation.current) return
    operation.current = true
    const requestGeneration = generation.current.invalidate()
    setBusy(true)
    setStatus(null)
    try {
      appendLog('info', 'Redirecting to /authorize (with a code_challenge generated in the browser)…')
      const url = await buildAuthorizeUrl(() => generation.current.isCurrent(requestGeneration))
      if (generation.current.isCurrent(requestGeneration)) window.location.href = url
    } catch (e) {
      setStatus(`Could not start sign-in: ${String(e)}`)
    } finally {
      operation.current = false
      setBusy(false)
    }
  }
  async function handleRefresh() {
    if (!tokens?.refresh_token || operation.current) return
    operation.current = true
    const requestGeneration = generation.current.current()
    setBusy(true)
    try {
      appendLog('info', 'POST /token (grant_type=refresh_token) — rotating…')
      const previous = tokens.refresh_token
      preserveAccessOnlySession(storage, tokens)
      const next = await refreshTokens(previous, tokens)
      if (!generation.current.isCurrent(requestGeneration)) return
      stashPreviousRefreshToken(previous)
      saveTokens(next)
      setTokens(next)
      appendLog('success', 'New access_token + new refresh_token. The old refresh_token is now ROTATED.')
    } catch (e) {
      if (!generation.current.isCurrent(requestGeneration)) return
      if (e instanceof OAuthApiError && e.code === 'invalid_grant') {
        generation.current.invalidate()
        clearTokens()
        setTokens(null)
        operation.current = false
        setBusy(false)
        setStatus('This session can no longer be refreshed. Sign in again.')
      } else {
        setTokens(preserveAccessOnlySession(storage, tokens))
        appendLog(
          'error',
          `${e instanceof OAuthApiError ? `${e.code}: ${e.message}` : String(e)}. The refresh outcome could not be confirmed. Its refresh token was discarded; sign out and sign in again.`,
        )
      }
    } finally {
      if (generation.current.isCurrent(requestGeneration)) {
        operation.current = false
        setBusy(false)
      }
    }
  }
  async function handleSimulateTheft() {
    if (operation.current) return
    const stale = loadPreviousRefreshToken()
    if (!stale) {
      appendLog('info', 'No "old" refresh token yet — click "Refresh token" first.')
      return
    }
    operation.current = true
    const requestGeneration = generation.current.current()
    setBusy(true)
    try {
      appendLog('danger', 'Reusing an ALREADY-ROTATED refresh token (attack simulation)…')
      const result = await refreshTokens(stale, tokens ?? undefined)
      if (!generation.current.isCurrent(requestGeneration)) return
      saveTokens(result)
      setTokens(result)
      appendLog('error', 'This should never succeed! Report an implementation bug.')
    } catch (e) {
      if (!generation.current.isCurrent(requestGeneration)) return
      if (e instanceof OAuthApiError) {
        appendLog(
          'danger',
          `Server rejected the rotated token: ${e.code} — the response is indistinguishable from "unknown token".`,
        )
        appendLog('info', "You'll see the REUSE_DETECTED confirmation in the admin console (:5173).")
        appendLog('info', 'Your current (legitimate) refresh_token no longer works either — try "Refresh token".')
      } else {
        appendLog('error', String(e))
      }
    } finally {
      if (generation.current.isCurrent(requestGeneration)) {
        operation.current = false
        setBusy(false)
      }
    }
  }
  async function handleLogout() {
    const current = tokens
    const requestGeneration = generation.current.invalidate()
    clearTokens()
    setTokens(null)
    setProfile(null)
    operation.current = false
    setBusy(false)
    setStatus('Signed out locally. Confirming token revocation…')
    const results = current ? await revokeSession(current) : []
    if (!generation.current.isCurrent(requestGeneration)) return
    setStatus(
      results.every((result) => result.status === 'fulfilled')
        ? 'Signed out. Both tokens were revoked.'
        : 'Signed out locally. Token revocation could not be confirmed; outstanding tokens may remain valid until expiry.',
    )
  }
  if (!tokens) {
    return <LoggedOutView onLogin={handleLogin} busy={busy} status={status} />
  }
  return (
    <LoggedInView
      tokens={tokens}
      userInfo={profile?.token === tokens.access_token ? (profile.info ?? null) : null}
      userInfoError={profile?.token === tokens.access_token ? (profile.error ?? null) : null}
      busy={busy}
      log={log}
      onRefresh={handleRefresh}
      onSimulateTheft={handleSimulateTheft}
      onLogout={handleLogout}
    />
  )
}
function LoggedOutView({ onLogin, busy, status }: { onLogin: () => void; busy: boolean; status: string | null }) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-8 p-6">
      <div className="flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-600 text-lg font-bold text-white">
          A
        </div>
        <span className="text-xl font-semibold">Acme Notes</span>
      </div>
      <div className="w-full max-w-sm rounded-2xl border border-slate-200 bg-white p-8 text-center shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h1 className="mb-2 text-lg font-semibold">Log in to Acme Notes</h1>
        <p className="mb-6 text-sm text-slate-500 dark:text-slate-400">
          This app is a fictional third-party client — it demonstrates the Authorization Code Flow + PKCE as a{' '}
          <strong>public client</strong>, with no client_secret anywhere in the code.
        </p>
        <button
          onClick={onLogin}
          disabled={busy}
          className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-slate-700 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-200"
        >
          {busy ? 'Starting sign-in…' : 'Log in with MyAuth'}
        </button>
        {status && (
          <p role="status" className="mt-4 text-sm">
            {status}
          </p>
        )}
      </div>
      <a
        href={`${AUTH_SERVER}/.well-known/openid-configuration`}
        target="_blank"
        rel="noreferrer"
        className="text-xs text-slate-500 underline underline-offset-2 hover:text-slate-600 dark:text-slate-400 dark:hover:text-slate-300"
      >
        view the server's discovery document →
      </a>
    </div>
  )
}
function LoggedInView({
  tokens,
  userInfo,
  userInfoError,
  busy,
  log,
  onRefresh,
  onSimulateTheft,
  onLogout,
}: {
  tokens: TokenSet
  userInfo: UserInfo | null
  userInfoError: string | null
  busy: boolean
  log: LogEntry[]
  onRefresh: () => void
  onSimulateTheft: () => void
  onLogout: () => void
}) {
  const now = useTickingClock(1000)
  const expiresAt = tokens.obtainedAt + tokens.expires_in * 1000
  const secondsLeft = Math.max(0, Math.round((expiresAt - now) / 1000))
  return (
    <div className="mx-auto flex min-h-screen max-w-3xl flex-col gap-6 p-6">
      <header className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600 text-sm font-bold text-white">
            A
          </div>
          <span className="font-semibold">Acme Notes</span>
        </div>
        <button
          onClick={onLogout}
          className="rounded-lg border border-slate-200 px-3 py-1.5 text-sm hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
        >
          Log out
        </button>
      </header>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Logged in as</h2>
        {userInfo ? (
          <div className="flex items-center gap-4">
            <div className="flex h-12 w-12 items-center justify-center rounded-full bg-indigo-100 text-lg font-semibold text-indigo-700 dark:bg-indigo-900 dark:text-indigo-200">
              {(userInfo.preferred_username ?? userInfo.sub).slice(0, 1).toUpperCase()}
            </div>
            <div>
              <p className="font-medium">{userInfo.preferred_username ?? userInfo.sub}</p>
              <p className="text-sm text-slate-500 dark:text-slate-400">{userInfo.email}</p>
            </div>
          </div>
        ) : userInfoError ? (
          <p className="text-sm text-red-600 dark:text-red-400">/userinfo: {userInfoError}</p>
        ) : (
          <p className="text-sm text-slate-500 dark:text-slate-400">Loading /userinfo…</p>
        )}
        <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
          access_token expires in <strong>{secondsLeft}s</strong> · scope: <code>{tokens.scope}</code>
        </p>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Token lifecycle</h2>
        {!tokens.refresh_token && (
          <p role="status" className="mb-3 text-sm">
            Refresh is unavailable. Sign out and sign in again to start a new session.
          </p>
        )}
        <div className="flex flex-wrap gap-3">
          <button
            disabled={busy || !tokens.refresh_token}
            onClick={onRefresh}
            className="rounded-lg bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            Refresh token
          </button>
          <button
            disabled={busy}
            onClick={onSimulateTheft}
            className="rounded-lg bg-red-600 px-3 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-50"
          >
            🚨 Simulate token theft
          </button>
        </div>
        <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
          "Simulate theft" reuses the previous (already-rotated) refresh token — exactly what an attacker who
          intercepted the token before rotation would do.
        </p>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Event log</h2>
        <ul aria-live="polite" aria-relevant="additions" className="space-y-1.5 font-mono text-xs">
          {log.length === 0 && <li className="text-slate-500 dark:text-slate-400">No events yet.</li>}
          {log.map((entry, i) => (
            <li
              key={`${entry.at}-${entry.kind}-${i}`}
              className={
                entry.kind === 'danger'
                  ? 'text-red-600 dark:text-red-400'
                  : entry.kind === 'error'
                    ? 'text-amber-600 dark:text-amber-400'
                    : entry.kind === 'success'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
              }
            >
              <span className="opacity-60">{entry.at}</span> {entry.text}
            </li>
          ))}
        </ul>
      </section>

      <TokenInspectorSection tokens={tokens} />
    </div>
  )
}
function TokenInspectorSection({ tokens }: { tokens: TokenSet }) {
  const [open, setOpen] = useState(false)
  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
      <button
        aria-expanded={open}
        aria-controls="raw-token-content"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between text-left"
      >
        <h2 className="text-sm font-medium text-slate-500 dark:text-slate-400">
          Raw tokens (paste into the JWT Inspector)
        </h2>
        <span className="text-slate-500 dark:text-slate-400">{open ? '−' : '+'}</span>
      </button>
      {open && (
        <div id="raw-token-content" className="mt-4 space-y-3">
          <TokenBlock label="access_token" value={tokens.access_token} />
          {tokens.id_token && <TokenBlock label="id_token" value={tokens.id_token} />}
          {tokens.refresh_token && (
            <TokenBlock label="refresh_token (opaque, not a JWT)" value={tokens.refresh_token} />
          )}
        </div>
      )}
    </section>
  )
}
function TokenBlock({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState(false)
  const decoded = decodeJwt(value)
  return (
    <div>
      <div className="mb-1 flex items-center justify-between">
        <span className="text-xs font-medium text-slate-500 dark:text-slate-400">{label}</span>
        <button
          aria-label={`Copy ${label}`}
          onClick={() => {
            setCopyError(false)
            navigator.clipboard
              .writeText(value)
              .then(() => {
                setCopied(true)
                setTimeout(() => setCopied(false), 1200)
              })
              .catch(() => setCopyError(true))
          }}
          className="text-xs text-indigo-600 hover:underline dark:text-indigo-400"
        >
          {copyError ? 'Copy failed' : copied ? 'copied ✓' : 'copy'}
        </button>
      </div>
      <code className="block max-h-16 overflow-y-auto break-all rounded-lg bg-slate-100 p-2 text-[10px] leading-relaxed dark:bg-slate-800">
        {value}
      </code>
      {decoded && (
        <p className="mt-1 text-[10px] text-slate-500 dark:text-slate-400">
          sub={String(decoded.payload.sub)} exp={String(decoded.payload.exp)}
        </p>
      )}
    </div>
  )
}
