import { useEffect, useState } from 'react'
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
import { clearTokens, loadPreviousRefreshToken, loadTokens, saveTokens, stashPreviousRefreshToken } from '../lib/storage'
import { decodeJwt } from '../lib/jwt'

type LogEntry = { at: string; kind: 'info' | 'success' | 'error' | 'danger'; text: string }

/** `Date.now()` during render is impure (flagged by lint: react/purity) — state is kept
 *  in useState and refreshed via interval, so the countdown to token expiry actually
 *  ticks live instead of freezing at the value from the first render. */
function useTickingClock(intervalMs: number): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs)
    return () => clearInterval(id)
  }, [intervalMs])
  return now
}

export function HomePage() {
  const [tokens, setTokens] = useState<TokenSet | null>(() => loadTokens())
  const [userInfo, setUserInfo] = useState<UserInfo | null>(null)
  const [userInfoError, setUserInfoError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [log, setLog] = useState<LogEntry[]>([])

  const appendLog = (kind: LogEntry['kind'], text: string) =>
    setLog((prev) => [{ at: new Date().toLocaleTimeString('en-US'), kind, text }, ...prev].slice(0, 12))

  useEffect(() => {
    if (!tokens) return
    let cancelled = false
    // This effect synchronizes with an EXTERNAL system (the /userinfo endpoint), which is
    // exactly the case the rule excludes in its own description: we clear the previous
    // error because a token change invalidates the result of the previous request.
    // oxlint-disable-next-line react/set-state-in-effect
    setUserInfoError(null)
    fetchUserInfo(tokens.access_token)
      .then((info) => {
        if (!cancelled) setUserInfo(info)
      })
      .catch((e: unknown) => {
        // Without a separate error state, a failure was INDISTINGUISHABLE from a request
        // still in flight, so "Loading /userinfo…" stayed on screen forever — easy to
        // hit, since the access token lives 10 minutes and the theft simulation
        // invalidates it.
        if (!cancelled) {
          setUserInfo(null)
          setUserInfoError(e instanceof OAuthApiError ? `${e.code}: ${e.message}` : String(e))
        }
      })
    return () => {
      cancelled = true
    }
  }, [tokens])

  async function handleLogin() {
    try {
      appendLog('info', 'Redirecting to /authorize (with a code_challenge generated in the browser)…')
      window.location.href = await buildAuthorizeUrl()
    } catch (e) {
      // crypto.subtle is undefined outside a secure context — it works on localhost, but
      // demoing over plain HTTP from a LAN address would make the button a silent no-op.
      appendLog('error', `Failed to build the PKCE request: ${String(e)}`)
    }
  }

  async function handleRefresh() {
    if (!tokens?.refresh_token) return
    setBusy(true)
    try {
      appendLog('info', 'POST /token (grant_type=refresh_token) — rotating…')
      const previous = tokens.refresh_token
      const next = await refreshTokens(previous)
      // We stash the old token ONLY after a successful rotation. Previously this
      // happened before the call, so a failed refresh left a token in storage that was
      // STILL VALID — which meant the "theft simulation" would succeed and the app
      // would wrongly accuse a working backend of an implementation bug.
      stashPreviousRefreshToken(previous)
      saveTokens(next)
      setTokens(next)
      appendLog('success', 'New access_token + new refresh_token. The old refresh_token is now ROTATED.')
    } catch (e) {
      appendLog('error', e instanceof OAuthApiError ? `${e.code}: ${e.message}` : String(e))
    } finally {
      setBusy(false)
    }
  }

  async function handleSimulateTheft() {
    const stale = loadPreviousRefreshToken()
    if (!stale) {
      appendLog('info', 'No "old" refresh token yet — click "Refresh token" first.')
      return
    }
    setBusy(true)
    try {
      appendLog('danger', 'Reusing an ALREADY-ROTATED refresh token (attack simulation)…')
      const result = await refreshTokens(stale)
      saveTokens(result)
      setTokens(result)
      appendLog('error', 'This should never succeed! Report an implementation bug.')
    } catch (e) {
      if (e instanceof OAuthApiError) {
        // The server DELIBERATELY returns the same response for "reuse detected" and
        // "unknown token" (RefreshTokenFlow: we don't tip off an attacker that we
        // detected reuse) — so the client can't claim with certainty that this was
        // reuse detection. Confirmation lives in the admin console, where the
        // REUSE_DETECTED event appears ONLY on this path.
        appendLog('danger', `Server rejected the rotated token: ${e.code} — the response is indistinguishable from "unknown token".`)
        appendLog('info', "You'll see the REUSE_DETECTED confirmation in the admin console (:5173).")
        appendLog('info', 'Your current (legitimate) refresh_token no longer works either — try "Refresh token".')
      } else {
        appendLog('error', String(e))
      }
    } finally {
      setBusy(false)
    }
  }

  async function handleLogout() {
    let revoked = true
    if (tokens) {
      appendLog('info', 'POST /token/revoke — revoking the refresh token AND the access token…')
      // Both tokens: revoking just the refresh token isn't enough, since the access
      // token JWT would keep working for its full 10-minute TTL, despite the "logged
      // out server-side" message.
      const results = await revokeSession(tokens)
      revoked = results.every((r) => r.status === 'fulfilled')
    }
    clearTokens()
    setTokens(null)
    setUserInfo(null)
    setUserInfoError(null)
    appendLog(
      revoked ? 'success' : 'error',
      revoked
        ? 'Logged out locally and server-side (both tokens revoked).'
        : 'Logged out locally, but server-side revocation of at least one token failed — it remains valid until it expires naturally.',
    )
  }

  if (!tokens) {
    return <LoggedOutView onLogin={handleLogin} />
  }

  return (
    <LoggedInView
      tokens={tokens}
      userInfo={userInfo}
      userInfoError={userInfoError}
      busy={busy}
      log={log}
      onRefresh={handleRefresh}
      onSimulateTheft={handleSimulateTheft}
      onLogout={handleLogout}
    />
  )
}

function LoggedOutView({ onLogin }: { onLogin: () => void }) {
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
          className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-slate-700 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-200"
        >
          Log in with MyAuth
        </button>
      </div>
      <a
        href={`${AUTH_SERVER}/.well-known/openid-configuration`}
        target="_blank"
        rel="noreferrer"
        className="text-xs text-slate-400 underline underline-offset-2 hover:text-slate-600 dark:hover:text-slate-300"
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
          <p className="text-sm text-slate-400">Loading /userinfo…</p>
        )}
        <p className="mt-4 text-xs text-slate-400">
          access_token expires in <strong>{secondsLeft}s</strong> · scope: <code>{tokens.scope}</code>
        </p>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Token lifecycle</h2>
        <div className="flex flex-wrap gap-3">
          <button
            disabled={busy}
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
        <p className="mt-3 text-xs text-slate-400">
          "Simulate theft" reuses the previous (already-rotated) refresh token — exactly what an attacker who
          intercepted the token before rotation would do.
        </p>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Event log</h2>
        <ul className="space-y-1.5 font-mono text-xs">
          {log.length === 0 && <li className="text-slate-400">No events yet.</li>}
          {log.map((entry, i) => (
            <li
              key={i}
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
      <button onClick={() => setOpen((o) => !o)} className="flex w-full items-center justify-between text-left">
        <h2 className="text-sm font-medium text-slate-500 dark:text-slate-400">Raw tokens (paste into the JWT Inspector)</h2>
        <span className="text-slate-400">{open ? '−' : '+'}</span>
      </button>
      {open && (
        <div className="mt-4 space-y-3">
          <TokenBlock label="access_token" value={tokens.access_token} />
          {tokens.id_token && <TokenBlock label="id_token" value={tokens.id_token} />}
          {tokens.refresh_token && <TokenBlock label="refresh_token (opaque, not a JWT)" value={tokens.refresh_token} />}
        </div>
      )}
    </section>
  )
}

function TokenBlock({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false)
  const decoded = decodeJwt(value)
  return (
    <div>
      <div className="mb-1 flex items-center justify-between">
        <span className="text-xs font-medium text-slate-500 dark:text-slate-400">{label}</span>
        <button
          onClick={() => {
            navigator.clipboard
              .writeText(value)
              .then(() => {
                setCopied(true)
                setTimeout(() => setCopied(false), 1200)
              })
              .catch(() => undefined)
          }}
          className="text-xs text-indigo-600 hover:underline dark:text-indigo-400"
        >
          {copied ? 'copied ✓' : 'copy'}
        </button>
      </div>
      <code className="block max-h-16 overflow-y-auto break-all rounded-lg bg-slate-100 p-2 text-[10px] leading-relaxed dark:bg-slate-800">
        {value}
      </code>
      {decoded && (
        <p className="mt-1 text-[10px] text-slate-400">
          sub={String(decoded.payload.sub)} exp={String(decoded.payload.exp)}
        </p>
      )}
    </div>
  )
}
