import { useEffect, useState } from 'react'
import {
  buildAuthorizeUrl,
  fetchUserInfo,
  OAuthApiError,
  refreshTokens,
  revokeToken,
  type TokenSet,
  type UserInfo,
} from '../lib/oauth'
import { clearTokens, loadPreviousRefreshToken, loadTokens, saveTokens, stashPreviousRefreshToken } from '../lib/storage'
import { decodeJwt } from '../lib/jwt'

type LogEntry = { at: string; kind: 'info' | 'success' | 'error' | 'danger'; text: string }

/** `Date.now()` w renderze jest impure (złapane przez lint: react/purity) — trzyma się stan
 *  w useState i odświeża przez interval, więc odliczanie do wygaśnięcia tokena faktycznie
 *  tyka na żywo zamiast zamrozić się na wartości z pierwszego renderu. */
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
  const [busy, setBusy] = useState(false)
  const [log, setLog] = useState<LogEntry[]>([])

  const appendLog = (kind: LogEntry['kind'], text: string) =>
    setLog((prev) => [{ at: new Date().toLocaleTimeString('pl-PL'), kind, text }, ...prev].slice(0, 12))

  useEffect(() => {
    if (tokens) {
      fetchUserInfo(tokens.access_token)
        .then(setUserInfo)
        .catch(() => setUserInfo(null))
    }
  }, [tokens])

  async function handleLogin() {
    appendLog('info', 'Przekierowanie do /authorize (z code_challenge wygenerowanym w przeglądarce)…')
    window.location.href = await buildAuthorizeUrl()
  }

  async function handleRefresh() {
    if (!tokens?.refresh_token) return
    setBusy(true)
    try {
      stashPreviousRefreshToken(tokens.refresh_token)
      appendLog('info', 'POST /token (grant_type=refresh_token) — rotacja…')
      const next = await refreshTokens(tokens.refresh_token)
      saveTokens(next)
      setTokens(next)
      appendLog('success', 'Nowy access_token + nowy refresh_token. Stary refresh_token jest teraz ROTATED.')
    } catch (e) {
      appendLog('error', e instanceof OAuthApiError ? `${e.code}: ${e.message}` : String(e))
    } finally {
      setBusy(false)
    }
  }

  async function handleSimulateTheft() {
    const stale = loadPreviousRefreshToken()
    if (!stale) {
      appendLog('info', 'Brak jeszcze "starego" refresh tokena — najpierw kliknij "Odśwież token".')
      return
    }
    setBusy(true)
    try {
      appendLog('danger', 'Ponowne użycie JUŻ ZROTOWANEGO refresh tokena (symulacja ataku)…')
      const result = await refreshTokens(stale)
      saveTokens(result)
      setTokens(result)
      appendLog('error', 'To nie powinno się udać! Zgłoś błąd w implementacji.')
    } catch (e) {
      if (e instanceof OAuthApiError) {
        appendLog('danger', `🚨 REUSE DETECTED przez serwer: ${e.code} — cała rodzina tokenów została unieważniona.`)
        appendLog('info', 'Twój bieżący (legalny) refresh_token też już nie działa — spróbuj "Odśwież token".')
      } else {
        appendLog('error', String(e))
      }
    } finally {
      setBusy(false)
    }
  }

  async function handleLogout() {
    if (tokens?.refresh_token) {
      appendLog('info', 'POST /token/revoke — unieważniam całą rodzinę refresh tokenów…')
      await revokeToken(tokens.refresh_token).catch(() => undefined)
    }
    clearTokens()
    setTokens(null)
    setUserInfo(null)
    appendLog('success', 'Wylogowano lokalnie i po stronie serwera.')
  }

  if (!tokens) {
    return <LoggedOutView onLogin={handleLogin} />
  }

  return (
    <LoggedInView
      tokens={tokens}
      userInfo={userInfo}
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
        <h1 className="mb-2 text-lg font-semibold">Zaloguj się do Acme Notes</h1>
        <p className="mb-6 text-sm text-slate-500 dark:text-slate-400">
          Ta aplikacja to fikcyjny klient trzeciej strony — demonstruje Authorization Code Flow + PKCE jako{' '}
          <strong>public client</strong>, bez żadnego client_secret w kodzie.
        </p>
        <button
          onClick={onLogin}
          className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-slate-700 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-200"
        >
          Zaloguj się przez MyAuth
        </button>
      </div>
      <a
        href="http://localhost:8080/.well-known/openid-configuration"
        target="_blank"
        rel="noreferrer"
        className="text-xs text-slate-400 underline underline-offset-2 hover:text-slate-600 dark:hover:text-slate-300"
      >
        zobacz discovery document serwera →
      </a>
    </div>
  )
}

function LoggedInView({
  tokens,
  userInfo,
  busy,
  log,
  onRefresh,
  onSimulateTheft,
  onLogout,
}: {
  tokens: TokenSet
  userInfo: UserInfo | null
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
          Wyloguj
        </button>
      </header>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Zalogowano jako</h2>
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
        ) : (
          <p className="text-sm text-slate-400">Ładowanie /userinfo…</p>
        )}
        <p className="mt-4 text-xs text-slate-400">
          access_token wygasa za <strong>{secondsLeft}s</strong> · scope: <code>{tokens.scope}</code>
        </p>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Cykl życia tokenów</h2>
        <div className="flex flex-wrap gap-3">
          <button
            disabled={busy}
            onClick={onRefresh}
            className="rounded-lg bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            Odśwież token
          </button>
          <button
            disabled={busy}
            onClick={onSimulateTheft}
            className="rounded-lg bg-red-600 px-3 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-50"
          >
            🚨 Symuluj kradzież tokena
          </button>
        </div>
        <p className="mt-3 text-xs text-slate-400">
          "Symuluj kradzież" ponownie używa poprzedniego (już zrotowanego) refresh tokena — dokładnie to zrobiłby
          atakujący, który przechwycił token przed rotacją.
        </p>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Log zdarzeń</h2>
        <ul className="space-y-1.5 font-mono text-xs">
          {log.length === 0 && <li className="text-slate-400">Brak zdarzeń jeszcze.</li>}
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
        <h2 className="text-sm font-medium text-slate-500 dark:text-slate-400">Surowe tokeny (do wklejenia w JWT Inspector)</h2>
        <span className="text-slate-400">{open ? '−' : '+'}</span>
      </button>
      {open && (
        <div className="mt-4 space-y-3">
          <TokenBlock label="access_token" value={tokens.access_token} />
          {tokens.id_token && <TokenBlock label="id_token" value={tokens.id_token} />}
          {tokens.refresh_token && <TokenBlock label="refresh_token (opaque, nie JWT)" value={tokens.refresh_token} />}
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
            navigator.clipboard.writeText(value).catch(() => undefined)
            setCopied(true)
            setTimeout(() => setCopied(false), 1200)
          }}
          className="text-xs text-indigo-600 hover:underline dark:text-indigo-400"
        >
          {copied ? 'skopiowano ✓' : 'kopiuj'}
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
