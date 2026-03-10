import type { TokenSet } from './oauth'

const TOKENS_KEY = 'oauth_tokens'
const PREVIOUS_REFRESH_KEY = 'oauth_previous_refresh_token'

export function saveTokens(tokens: TokenSet): void {
  sessionStorage.setItem(TOKENS_KEY, JSON.stringify(tokens))
}

/**
 * `JSON.parse` returns `any`, so assigning it straight to TokenSet was an UNCHECKED cast —
 * and sessionStorage can hold anything: a previous schema version, something a browser
 * extension wrote, or plain corruption. This ran inside a useState initializer with no
 * error boundary above it (HomePage.tsx), so a throw here crashed the whole app on first
 * render. We narrow the type and fail safe instead, exactly like jwt.ts's parseObject.
 */
export function loadTokens(): TokenSet | null {
  const raw = sessionStorage.getItem(TOKENS_KEY)
  if (!raw) return null
  try {
    const value: unknown = JSON.parse(raw)
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      return value as TokenSet
    }
    sessionStorage.removeItem(TOKENS_KEY)
    return null
  } catch {
    sessionStorage.removeItem(TOKENS_KEY)
    return null
  }
}

export function clearTokens(): void {
  sessionStorage.removeItem(TOKENS_KEY)
  sessionStorage.removeItem(PREVIOUS_REFRESH_KEY)
}

/** Kept separately purely for the "simulate token theft" demo — a real client wouldn't do this. */
export function stashPreviousRefreshToken(token: string): void {
  sessionStorage.setItem(PREVIOUS_REFRESH_KEY, token)
}

export function loadPreviousRefreshToken(): string | null {
  return sessionStorage.getItem(PREVIOUS_REFRESH_KEY)
}
