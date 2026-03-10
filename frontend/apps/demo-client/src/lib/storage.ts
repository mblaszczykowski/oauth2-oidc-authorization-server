import { createSessionTokenStorage } from '@oauth-server/shared/storage'
import type { TokenSet } from '@oauth-server/shared/oauth'

const PREVIOUS_REFRESH_KEY = 'oauth_previous_refresh_token'

/** Acme Notes' own slot in sessionStorage — see the shared factory for why the keys
 *  aren't baked into it. */
export const storage = createSessionTokenStorage({
  tokens: 'oauth_tokens',
  verifier: 'pkce_verifier',
  state: 'oauth_state',
  nonce: 'oidc_nonce',
})

export function saveTokens(tokens: TokenSet): void {
  storage.saveTokens(tokens)
}

export function loadTokens(): TokenSet | null {
  return storage.loadTokens()
}

export function clearTokens(): void {
  storage.clearTokens()
  sessionStorage.removeItem(PREVIOUS_REFRESH_KEY)
}

/** Kept separately purely for the "simulate token theft" demo — a real client wouldn't do this. */
export function stashPreviousRefreshToken(token: string): void {
  sessionStorage.setItem(PREVIOUS_REFRESH_KEY, token)
}

export function loadPreviousRefreshToken(): string | null {
  return sessionStorage.getItem(PREVIOUS_REFRESH_KEY)
}
