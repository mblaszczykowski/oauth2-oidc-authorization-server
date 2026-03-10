import { useEffect, useRef, useState } from 'react'
import { completeAuthorization, describeOAuthError, type OAuthClientConfig, type TokenSet } from './oauth'
import type { TokenStorage } from './storage'

export interface OAuthCallbackOptions {
  config: OAuthClientConfig
  storage: TokenStorage
  /** Runs once, after the tokens are already persisted — typically a redirect away from
   *  the callback URL. */
  onSuccess: (tokens: TokenSet) => void
}

/**
 * Drives the /callback page for both apps: it is the same handshake, only the screen
 * around it differs.
 *
 * @returns a message to show if the login failed, or null while it is still running.
 */
export function useOAuthCallback({ config, storage, onSuccess }: OAuthCallbackOptions): string | null {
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

    completeAuthorization(config, storage, params)
      .then(onSuccess)
      .catch((e: unknown) => setError(describeOAuthError(e)))
    // Empty deps on purpose: the guard above already makes this a once-per-page-load
    // operation, so re-running it on a re-render could only ever replay a code the
    // server has already burned.
  }, [])
  /* oxlint-enable react/set-state-in-effect */

  return error
}
