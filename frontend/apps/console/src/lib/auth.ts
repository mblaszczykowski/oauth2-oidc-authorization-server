import { useSyncExternalStore } from 'react'
import { SessionGeneration } from '@oauth-server/shared/sessionGeneration'
import { decodeJwt } from '@oauth-server/shared/jwt'
import {
  OAuthApiError,
  OAuthFlowError,
  accessTokenExpiresAt,
  buildAuthorizeUrl,
  isAccessTokenExpiring,
  refreshTokens,
  preserveAccessOnlySession,
  revokeSession,
  type TokenSet,
} from '@oauth-server/shared/oauth'
import { CLIENT_CONFIG, storage } from './config'
const RETURN_TO_KEY = 'console_return_to'
const EXPIRY_SKEW_MS = 30000
export interface Session {
  username: string
  scope: string
  accessToken: string
  expiresAt: number
}
let tokens: TokenSet | null = storage.loadTokens()
let session: Session | null = toSession(tokens)
const generation = new SessionGeneration()
let refreshUncertain = false
let refreshInFlight: Promise<string | null> | null = null
const listeners = new Set<() => void>()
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
  session = toSession(next)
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
async function runRefresh(): Promise<string | null> {
  const current = tokens
  const requestGeneration = generation.current()
  if (!current?.refresh_token) {
    endSession()
    return null
  }
  try {
    // A reload during the request must never recover a refresh token that may already be rotated.
    preserveAccessOnlySession(storage, current)
    const next = await refreshTokens(CLIENT_CONFIG, current.refresh_token, current)
    if (!generation.isCurrent(requestGeneration)) return null
    const merged: TokenSet = { ...next, refresh_token: next.refresh_token ?? current.refresh_token }
    storage.saveTokens(merged)
    publish(merged)
    return merged.access_token
  } catch (error) {
    if (!generation.isCurrent(requestGeneration)) return null
    if (
      error instanceof OAuthApiError &&
      ['invalid_grant', 'invalid_client', 'unauthorized_client'].includes(error.code)
    ) {
      endSession()
      return null
    }
    refreshUncertain = true
    publish(preserveAccessOnlySession(storage, current))
    throw error
  }
}
export function renewAccessToken(): Promise<string | null> {
  if (refreshUncertain)
    return Promise.reject(
      new OAuthFlowError(
        'The previous refresh result could not be confirmed. Sign in again; the old refresh token will not be replayed.',
      ),
    )
  if (refreshInFlight) return refreshInFlight
  const request = runRefresh().finally(() => {
    if (refreshInFlight === request) refreshInFlight = null
  })
  refreshInFlight = request
  return request
}
export function getAccessToken(): Promise<string | null> {
  if (!tokens) return Promise.resolve(null)
  if (!isAccessTokenExpiring(tokens, Date.now(), refreshUncertain || !tokens.refresh_token ? 0 : EXPIRY_SKEW_MS)) {
    return Promise.resolve(tokens.access_token)
  }
  return renewAccessToken()
}
export function endSession(): void {
  generation.invalidate()
  refreshInFlight = null
  refreshUncertain = false
  storage.clearTokens()
  storage.clearHandshake()
  publish(null)
}
export async function signOut(): Promise<void> {
  const current = tokens
  endSession()
  if (current) await revokeSession(CLIENT_CONFIG, current)
}
export async function signIn(returnTo: string): Promise<void> {
  endSession()
  const requestGeneration = generation.current()
  sessionStorage.setItem(RETURN_TO_KEY, returnTo)
  const url = await buildAuthorizeUrl(CLIENT_CONFIG, storage, () => generation.isCurrent(requestGeneration))
  if (generation.isCurrent(requestGeneration)) window.location.href = url
}
export function consumeReturnTo(): string {
  const target = sessionStorage.getItem(RETURN_TO_KEY)
  sessionStorage.removeItem(RETURN_TO_KEY)
  if (!target || !target.startsWith('/') || target.startsWith('//') || target.startsWith('/callback')) {
    return '/dashboard'
  }
  return target
}
