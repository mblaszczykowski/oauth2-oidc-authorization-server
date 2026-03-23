import { useEffect, useRef, useState } from 'react'
import { completeAuthorization, describeOAuthError, type OAuthClientConfig, type TokenSet } from './oauth'
import type { TokenStorage } from './storage'
export interface OAuthCallbackOptions {
  config: OAuthClientConfig
  storage: TokenStorage
  onSuccess: (tokens: TokenSet) => void
}
export function useOAuthCallback({ config, storage, onSuccess }: OAuthCallbackOptions): string | null {
  const [error, setError] = useState<string | null>(null)
  const exchangeStarted = useRef(false)
  useEffect(() => {
    if (exchangeStarted.current) return
    exchangeStarted.current = true
    const params = new URLSearchParams(window.location.search)
    window.history.replaceState(null, '', window.location.pathname)
    completeAuthorization(config, storage, params)
      .then(onSuccess)
      .catch((e: unknown) => setError(describeOAuthError(e)))
  }, [])
  return error
}
