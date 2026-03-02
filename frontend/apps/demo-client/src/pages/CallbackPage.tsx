import { useEffect, useRef, useState } from 'react'
import { exchangeCodeForTokens, OAuthApiError, validateIdToken } from '../lib/oauth'
import { saveTokens } from '../lib/storage'

function clearHandshakeState() {
  sessionStorage.removeItem('pkce_verifier')
  sessionStorage.removeItem('oauth_state')
  sessionStorage.removeItem('oidc_nonce')
}

export function CallbackPage() {
  const [error, setError] = useState<string | null>(null)
  // React StrictMode (dev) mount->unmount->remount odpala ten efekt dwukrotnie. Authorization
  // code jest jednorazowy — bez tej straży druga wymiana dostałaby invalid_grant i na chwilę
  // pokazała błąd zanim pierwsza (udana) wymiana zdąży przekierować (znalezione przy audycie).
  const exchangeStarted = useRef(false)

  // Cały ten efekt synchronizuje z systemami ZEWNĘTRZNYMI (URL callbacku + token endpoint),
  // czyli przypadek, który reguła set-state-in-effect jawnie wyłącza w swoim opisie.
  /* oxlint-disable react/set-state-in-effect */
  useEffect(() => {
    if (exchangeStarted.current) return
    exchangeStarted.current = true

    const params = new URLSearchParams(window.location.search)
    // Kod znika z paska adresu i z historii NATYCHMIAST, zanim cokolwiek innego się wydarzy —
    // wcześniej zostawał tam na wszystkich czterech ścieżkach błędu, w nieskończoność.
    window.history.replaceState(null, '', window.location.pathname)

    const code = params.get('code')
    const state = params.get('state')
    const errorParam = params.get('error')

    if (errorParam) {
      setError(`${errorParam} — ${params.get('error_description') ?? ''}`)
      return
    }

    const expectedState = sessionStorage.getItem('oauth_state')
    const verifier = sessionStorage.getItem('pkce_verifier')

    if (!code || !verifier) {
      setError('Brak "code" albo zgubiony code_verifier (sesja wygasła?).')
      return
    }
    // !expectedState: gdyby obie strony były null, porównanie przechodziło — a to jest
    // sprawdzenie CSRF, więc brak oczekiwanego state musi być odmową, nie zgodą.
    if (!expectedState || state !== expectedState) {
      setError('Niezgodny "state" — możliwa próba CSRF, przerywam logowanie.')
      return
    }

    exchangeCodeForTokens(code, verifier)
      .then((tokens) => {
        if (tokens.id_token) {
          validateIdToken(tokens.id_token, sessionStorage.getItem('oidc_nonce'))
        }
        saveTokens(tokens)
        clearHandshakeState()
        // replace(), nie href=: href PUSHUJE wpis w historii, więc /callback?code=... zostawał
        // jako poprzedni wpis. Cofnięcie ponawiało wymianę jednorazowego kodu (invalid_grant)
        // albo wieszało stronę na "Kończę logowanie…" po przywróceniu z bfcache.
        window.location.replace('/')
      })
      .catch((e: unknown) => {
        clearHandshakeState()
        setError(e instanceof OAuthApiError ? `${e.code} — ${e.message}` : String(e))
      })
  }, [])
  /* oxlint-enable react/set-state-in-effect */

  if (error) {
    return (
      <div className="flex min-h-screen items-center justify-center p-6">
        <div className="max-w-md rounded-xl border border-red-200 bg-red-50 p-6 text-red-800 dark:border-red-900 dark:bg-red-950 dark:text-red-200">
          <h1 className="mb-2 font-semibold">Logowanie nie powiodło się</h1>
          <p className="text-sm">{error}</p>
          <a href="/" className="mt-4 inline-block text-sm underline underline-offset-2">
            ← Wróć do Acme Notes
          </a>
        </div>
      </div>
    )
  }

  return (
    <div className="flex min-h-screen items-center justify-center">
      <p className="animate-pulse text-slate-500 dark:text-slate-400">Kończę logowanie…</p>
    </div>
  )
}
