import type { TokenSet } from './oauth'

const TOKENS_KEY = 'oauth_tokens'
const PREVIOUS_REFRESH_KEY = 'oauth_previous_refresh_token'

export function saveTokens(tokens: TokenSet): void {
  sessionStorage.setItem(TOKENS_KEY, JSON.stringify(tokens))
}

export function loadTokens(): TokenSet | null {
  const raw = sessionStorage.getItem(TOKENS_KEY)
  return raw ? (JSON.parse(raw) as TokenSet) : null
}

export function clearTokens(): void {
  sessionStorage.removeItem(TOKENS_KEY)
  sessionStorage.removeItem(PREVIOUS_REFRESH_KEY)
}

/** Trzymane osobno wyłącznie do demo "symuluj kradzież tokena" — realny klient by tego nie robił. */
export function stashPreviousRefreshToken(token: string): void {
  sessionStorage.setItem(PREVIOUS_REFRESH_KEY, token)
}

export function loadPreviousRefreshToken(): string | null {
  return sessionStorage.getItem(PREVIOUS_REFRESH_KEY)
}
