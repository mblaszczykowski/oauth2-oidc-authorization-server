import { useSyncExternalStore } from 'react'
import { decodeJwt } from '@oauth-server/shared/jwt'
import {
  accessTokenExpiresAt,
  buildAuthorizeUrl,
  isAccessTokenExpiring,
  refreshTokens,
  revokeSession,
  type TokenSet,
} from '@oauth-server/shared/oauth'
import { CLIENT_CONFIG, storage } from './config'

const RETURN_TO_KEY = 'console_return_to'

/** A token with two seconds left is worthless: the request carrying it can easily land
 *  after it expires, and the caller would then see a 401 it cannot tell apart from a real
 *  authorization failure. */
const EXPIRY_SKEW_MS = 30_000

/** Renew this long BEFORE expiry rather than waiting for the first 401. The SSE stream is
 *  the reason: EventSource keeps its URL — token included — for the life of the
 *  connection, so an unattended dashboard would otherwise go quiet after ten minutes and
 *  retry forever against a token the server has already stopped accepting. */
const PROACTIVE_REFRESH_LEAD_MS = 60_000

export interface Session {
  username: string
  scope: string
  /** Part of the snapshot on purpose: a refresh changes it, and consumers that pinned a
   *  token into a long-lived connection (see useLiveEvents) must rebuild on that. */
  accessToken: string
  expiresAt: number
}

let tokens: TokenSet | null = storage.loadTokens()
let session: Session | null = toSession(tokens)
let refreshTimer: ReturnType<typeof setTimeout> | undefined
let refreshInFlight: Promise<string | null> | null = null
const listeners = new Set<() => void>()

/** The access token carries `sub`; `preferred_username` is an OIDC claim and lives in the
 *  ID Token, so we look there first and fall back rather than showing a raw UUID. */
function displayName(current: TokenSet): string {
  const idClaims = current.id_token ? decodeJwt(current.id_token)?.payload : undefined
  const accessClaims = decodeJwt(current.access_token)?.payload
  for (const candidate of [idClaims?.preferred_username, idClaims?.sub, accessClaims?.sub]) {
    if (typeof candidate === 'string' && candidate.length > 0) return candidate
  }
  return 'unknown'
}

function toSession(current: TokenSet | null): Session | null {
  if (!current) return null
  return {
    username: displayName(current),
    scope: current.scope,
    accessToken: current.access_token,
    expiresAt: accessTokenExpiresAt(current),
  }
}

function publish(next: TokenSet | null): void {
  tokens = next
  // A NEW object every time, never a mutated one: useSyncExternalStore compares snapshots
  // by identity, and an in-place update would leave the nav bar showing the previous user.
  session = toSession(next)
  scheduleProactiveRefresh()
  for (const listener of listeners) listener()
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

function getSession(): Session | null {
  return session
}

export function useSession(): Session | null {
  return useSyncExternalStore(subscribe, getSession)
}

function scheduleProactiveRefresh(): void {
  clearTimeout(refreshTimer)
  refreshTimer = undefined
  if (!tokens?.refresh_token) return
  const delay = accessTokenExpiresAt(tokens) - Date.now() - PROACTIVE_REFRESH_LEAD_MS
  // Floor at a second so a token that arrives already near its expiry can't turn this
  // into a synchronous refresh loop.
  refreshTimer = setTimeout(() => void renewAccessToken(), Math.max(delay, 1_000))
}

async function runRefresh(): Promise<string | null> {
  const current = tokens
  if (!current?.refresh_token) {
    // No way to renew: the honest move is the login screen, not letting every panel fail
    // with a 401 it can't explain.
    endSession()
    return null
  }
  try {
    const next = await refreshTokens(CLIENT_CONFIG, current.refresh_token)
    // Rotation: the token we just spent is dead server-side. If the server ever stops
    // rotating it omits `refresh_token` from the response, and dropping it here would
    // silently downgrade the console to a ten-minute session.
    const merged: TokenSet = { ...next, refresh_token: next.refresh_token ?? current.refresh_token }
    storage.saveTokens(merged)
    publish(merged)
    return merged.access_token
  } catch {
    // Reuse detection, an expired family, a revoked session — from here they are
    // indistinguishable and all mean the same thing: log in again.
    endSession()
    return null
  }
}

/**
 * Forces a refresh, deduplicated: the dashboard fires several admin calls plus an SSE
 * reconnect at once, and without the shared promise each of them would spend the same
 * rotating refresh token — the second one landing as reuse detection and killing the
 * whole family.
 */
export function renewAccessToken(): Promise<string | null> {
  refreshInFlight ??= runRefresh().finally(() => {
    refreshInFlight = null
  })
  return refreshInFlight
}

/** Returns a token good for at least EXPIRY_SKEW_MS, renewing first if needed. */
export function getAccessToken(): Promise<string | null> {
  if (!tokens) return Promise.resolve(null)
  if (!isAccessTokenExpiring(tokens, Date.now(), EXPIRY_SKEW_MS)) {
    return Promise.resolve(tokens.access_token)
  }
  return renewAccessToken()
}

/** Local-only teardown, used when the server has already stopped honouring the token. */
export function endSession(): void {
  storage.clearTokens()
  storage.clearHandshake()
  publish(null)
}

export async function signOut(): Promise<void> {
  const current = tokens
  // Clear first: the UI must flip to the login screen immediately, even if the revocation
  // round-trip hangs.
  endSession()
  if (current) await revokeSession(CLIENT_CONFIG, current)
}

export async function signIn(returnTo: string): Promise<void> {
  sessionStorage.setItem(RETURN_TO_KEY, returnTo)
  window.location.href = await buildAuthorizeUrl(CLIENT_CONFIG, storage)
}

/**
 * Where to land after the callback. Anything that isn't a plain same-origin path is
 * discarded: this value is handed to location.replace(), so accepting "//evil.example"
 * would turn our own callback into an open redirect.
 */
export function consumeReturnTo(): string {
  const target = sessionStorage.getItem(RETURN_TO_KEY)
  sessionStorage.removeItem(RETURN_TO_KEY)
  if (!target || !target.startsWith('/') || target.startsWith('//') || target.startsWith('/callback')) {
    return '/dashboard'
  }
  return target
}

// Arm the timer for a session restored from sessionStorage. Sign-in ends in a full page
// load, so this module always starts from storage rather than from publish() — without
// this call the proactive path would only ever be armed by a refresh that had already
// happened, i.e. never.
scheduleProactiveRefresh()
