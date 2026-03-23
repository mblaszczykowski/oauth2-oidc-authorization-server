import { createSessionTokenStorage } from '@oauth-server/shared/storage'
import type { TokenSet } from '@oauth-server/shared/oauth'
const PREVIOUS_REFRESH_KEY = 'oauth_previous_refresh_token'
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
export function stashPreviousRefreshToken(token: string): void {
  sessionStorage.setItem(PREVIOUS_REFRESH_KEY, token)
}
export function loadPreviousRefreshToken(): string | null {
  return sessionStorage.getItem(PREVIOUS_REFRESH_KEY)
}
