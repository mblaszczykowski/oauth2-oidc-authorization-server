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
  // React StrictMode (dev) mount->unmount->remount fires this effect twice. The
  // authorization code is single-use — without this guard, the second exchange would
  // get invalid_grant and briefly show an error before the first (successful) exchange
  // has a chance to redirect (found during the audit).
  const exchangeStarted = useRef(false)

  // This whole effect synchronizes with EXTERNAL systems (the callback URL + the token
  // endpoint), which is exactly the case the set-state-in-effect rule explicitly
  // excludes in its own description.
  /* oxlint-disable react/set-state-in-effect */
  useEffect(() => {
    if (exchangeStarted.current) return
    exchangeStarted.current = true

    const params = new URLSearchParams(window.location.search)
    // The code disappears from the address bar and history IMMEDIATELY, before anything
    // else happens — previously it stayed there indefinitely on all four error paths.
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
      setError('Missing "code" or lost code_verifier (did the session expire?).')
      return
    }
    // !expectedState: if both sides were null, the comparison would pass — and this is a
    // CSRF check, so a missing expected state must be a rejection, not a match.
    if (!expectedState || state !== expectedState) {
      setError('Mismatched "state" — possible CSRF attempt, aborting login.')
      return
    }

    exchangeCodeForTokens(code, verifier)
      .then((tokens) => {
        if (tokens.id_token) {
          validateIdToken(tokens.id_token, sessionStorage.getItem('oidc_nonce'))
        }
        saveTokens(tokens)
        clearHandshakeState()
        // replace(), not href=: href PUSHES a history entry, so /callback?code=... stuck
        // around as the previous entry. Going back would re-attempt the single-use code
        // exchange (invalid_grant) or hang the page on "Finishing login…" when restored
        // from bfcache.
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
          <h1 className="mb-2 font-semibold">Login failed</h1>
          <p className="text-sm">{error}</p>
          <a href="/" className="mt-4 inline-block text-sm underline underline-offset-2">
            ← Back to Acme Notes
          </a>
        </div>
      </div>
    )
  }

  return (
    <div className="flex min-h-screen items-center justify-center">
      <p className="animate-pulse text-slate-500 dark:text-slate-400">Finishing login…</p>
    </div>
  )
}
