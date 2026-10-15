import { decodeJwt } from './jwt'
import { deriveCodeChallenge, generateCodeVerifier, generateOpaqueValue } from './pkce'
import type { TokenStorage } from './storage'
export interface OAuthClientConfig {
  authServer: string
  clientId: string
  redirectUri: string
  scope: string
}
export interface TokenSet {
  access_token: string
  refresh_token?: string
  id_token?: string
  token_type: string
  expires_in: number
  scope: string
  obtainedAt: number
}
export class OAuthApiError extends Error {
  code: string
  constructor(code: string, message: string) {
    super(message)
    this.code = code
  }
}
export class OAuthFlowError extends Error {}
export function describeOAuthError(error: unknown): string {
  if (error instanceof OAuthApiError) return `${error.code} — ${error.message}`
  if (error instanceof OAuthFlowError) return error.message
  return String(error)
}
export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
export async function parseErrorOrThrow(res: Response): Promise<never> {
  const value: unknown = await res.json().catch(() => null)
  const body = isRecord(value) ? value : {}
  throw new OAuthApiError(
    typeof body.error === 'string' ? body.error : `http_${res.status}`,
    typeof body.error_description === 'string' ? body.error_description : res.statusText,
  )
}
export function parseTokenSet(value: unknown, fallbackScope?: string, obtainedAt = Date.now()): TokenSet {
  if (
    !isRecord(value) ||
    typeof value.access_token !== 'string' ||
    !value.access_token.trim() ||
    typeof value.token_type !== 'string' ||
    value.token_type.toLowerCase() !== 'bearer' ||
    typeof value.expires_in !== 'number' ||
    !Number.isFinite(value.expires_in) ||
    value.expires_in <= 0 ||
    !Number.isFinite(obtainedAt) ||
    obtainedAt <= 0 ||
    (value.scope !== undefined && typeof value.scope !== 'string') ||
    (value.refresh_token !== undefined && (typeof value.refresh_token !== 'string' || !value.refresh_token)) ||
    (value.id_token !== undefined && (typeof value.id_token !== 'string' || !value.id_token))
  ) {
    throw new OAuthApiError('invalid_response', 'The token endpoint returned an invalid token set.')
  }
  const scope = value.scope ?? fallbackScope
  if (typeof scope !== 'string') throw new OAuthApiError('invalid_response', 'Token scope is missing.')
  return {
    access_token: value.access_token,
    token_type: 'Bearer',
    expires_in: value.expires_in,
    scope,
    obtainedAt,
    ...(typeof value.refresh_token === 'string' ? { refresh_token: value.refresh_token } : {}),
    ...(typeof value.id_token === 'string' ? { id_token: value.id_token } : {}),
  }
}
export function validateClientConfig(config: OAuthClientConfig): OAuthClientConfig {
  const server = new URL(config.authServer)
  const redirect = new URL(config.redirectUri)
  const loopback = (url: URL) => ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  for (const url of [server, redirect]) {
    if (
      (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback(url))) ||
      url.username ||
      url.password ||
      url.hash ||
      url.search
    ) {
      throw new OAuthFlowError(
        'OAuth URLs require HTTPS outside localhost and cannot contain credentials, query or fragment.',
      )
    }
  }
  if (!config.clientId.trim() || !config.scope.trim())
    throw new OAuthFlowError('OAuth client configuration is incomplete.')
  return config
}
export async function oauthFetch(url: string, init: RequestInit = {}): Promise<Response> {
  return fetch(url, { ...init, signal: init.signal ?? AbortSignal.timeout(15000) })
}
export async function buildAuthorizeUrl(
  config: OAuthClientConfig,
  storage: TokenStorage,
  isCurrent = () => true,
): Promise<string> {
  validateClientConfig(config)
  const verifier = generateCodeVerifier()
  const challenge = await deriveCodeChallenge(verifier)
  const state = generateOpaqueValue()
  const nonce = generateOpaqueValue()
  if (!isCurrent()) throw new OAuthFlowError('This sign-in attempt was superseded.')
  storage.saveHandshake({ verifier, state, nonce })
  const params = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    response_type: 'code',
    scope: config.scope,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  })
  return `${config.authServer}/authorize?${params.toString()}`
}
async function requestTokens(
  config: OAuthClientConfig,
  body: URLSearchParams,
  fallbackScope = config.scope,
): Promise<TokenSet> {
  validateClientConfig(config)
  const res = await oauthFetch(`${config.authServer}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  })
  if (!res.ok) await parseErrorOrThrow(res)
  return parseTokenSet(await res.json(), fallbackScope)
}
export function exchangeCodeForTokens(config: OAuthClientConfig, code: string, verifier: string): Promise<TokenSet> {
  return requestTokens(
    config,
    new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: config.redirectUri,
      client_id: config.clientId,
      code_verifier: verifier,
    }),
  )
}
export async function refreshTokens(
  config: OAuthClientConfig,
  refreshToken: string,
  previous?: TokenSet,
): Promise<TokenSet> {
  const next = await requestTokens(
    config,
    new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: config.clientId,
    }),
    previous?.scope ?? config.scope,
  )
  if (next.id_token) {
    validateIdToken(config, next.id_token, null)
    const before = previous?.id_token ? decodeJwt(previous.id_token)?.payload : null
    const after = decodeJwt(next.id_token)?.payload
    if (before && (before.sub !== after?.sub || (after?.nonce !== undefined && before.nonce !== after.nonce))) {
      throw new OAuthFlowError('Refreshed ID token does not match the signed-in identity.')
    }
  }
  return { ...next, refresh_token: next.refresh_token ?? refreshToken, id_token: next.id_token ?? previous?.id_token }
}
// A lost refresh response may mean rotation already committed. Never persist its old token for replay.
export function preserveAccessOnlySession(storage: TokenStorage, current: TokenSet): TokenSet {
  const accessOnly = { ...current }
  delete accessOnly.refresh_token
  storage.clearTokens()
  try {
    storage.saveTokens(accessOnly)
  } catch {
    storage.clearTokens()
  }
  return accessOnly
}
export async function completeAuthorization(
  config: OAuthClientConfig,
  storage: TokenStorage,
  params: URLSearchParams,
  isCurrent = () => true,
): Promise<TokenSet> {
  const state = params.get('state')
  const handshake = storage.loadHandshake()
  if (!handshake.state || state !== handshake.state) {
    throw new OAuthFlowError('Mismatched "state" — possible CSRF attempt, aborting login.')
  }
  const code = params.get('code')
  // Consume a matching transaction before the first await; it can be used only once.
  storage.clearHandshake()
  const errorParam = params.get('error')
  if (errorParam) throw new OAuthApiError(errorParam, params.get('error_description') ?? '')
  if (!code || !handshake.verifier || !handshake.nonce)
    throw new OAuthFlowError('Missing authorization code or expired login request. Start sign-in again.')
  const tokens = await exchangeCodeForTokens(config, code, handshake.verifier)
  if (config.scope.split(/\s+/).includes('openid') && !tokens.id_token)
    throw new OAuthFlowError('ID token is required for OpenID sign-in.')
  if (tokens.id_token) {
    validateIdToken(config, tokens.id_token, handshake.nonce)
  }
  if (!isCurrent()) throw new OAuthFlowError('The sign-in page was closed before sign-in completed.')
  storage.saveTokens(tokens)
  return tokens
}
export interface UserInfo {
  sub: string
  preferred_username?: string
  email?: string
  email_verified?: boolean
}
export async function fetchUserInfo(
  config: OAuthClientConfig,
  accessToken: string,
  expectedSubject: string,
): Promise<UserInfo> {
  const res = await oauthFetch(`${config.authServer}/userinfo`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  })
  if (!res.ok) await parseErrorOrThrow(res)
  const value: unknown = await res.json()
  if (
    !isRecord(value) ||
    typeof value.sub !== 'string' ||
    !value.sub ||
    value.sub !== expectedSubject ||
    ['preferred_username', 'email'].some((key) => value[key] !== undefined && typeof value[key] !== 'string') ||
    (value.email_verified !== undefined && typeof value.email_verified !== 'boolean')
  ) {
    throw new OAuthFlowError('UserInfo does not match the signed-in identity or has invalid claims.')
  }
  return value as unknown as UserInfo
}
export function validateIdToken(config: OAuthClientConfig, idToken: string, expectedNonce: string | null): void {
  const decoded = decodeJwt(idToken)
  const claims = decoded?.payload
  if (!claims) throw new OAuthFlowError('ID token is unreadable')
  if (decoded?.header.alg !== 'RS256' || !decoded.signatureB64)
    throw new OAuthFlowError('ID token: unexpected signing algorithm')
  if (
    typeof claims.sub !== 'string' ||
    !claims.sub ||
    typeof claims.iat !== 'number' ||
    !Number.isFinite(claims.iat) ||
    claims.iat * 1000 > Date.now() + 60000
  )
    throw new OAuthFlowError('ID token: invalid subject or issued-at claim')
  if (claims.iss !== config.authServer) throw new OAuthFlowError('ID token: unexpected issuer')
  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
  if (
    audience.length !== 1 ||
    audience[0] !== config.clientId ||
    (claims.azp !== undefined && claims.azp !== config.clientId)
  )
    throw new OAuthFlowError('ID token: unexpected audience')
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || claims.exp * 1000 <= Date.now()) {
    throw new OAuthFlowError('ID token has expired')
  }
  if (expectedNonce !== null && claims.nonce !== expectedNonce) {
    throw new OAuthFlowError('ID token: nonce does not match the request (possible replay)')
  }
}
export async function revokeToken(config: OAuthClientConfig, token: string): Promise<void> {
  const res = await oauthFetch(`${config.authServer}/token/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token, client_id: config.clientId }),
  })
  if (!res.ok) await parseErrorOrThrow(res)
}
export function revokeSession(config: OAuthClientConfig, tokens: TokenSet): Promise<PromiseSettledResult<void>[]> {
  return Promise.allSettled([
    tokens.refresh_token ? revokeToken(config, tokens.refresh_token) : Promise.resolve(),
    revokeToken(config, tokens.access_token),
  ])
}
export function accessTokenExpiresAt(tokens: TokenSet): number {
  return tokens.obtainedAt + tokens.expires_in * 1000
}
export function isAccessTokenExpiring(tokens: TokenSet, now: number, skewMs: number): boolean {
  return accessTokenExpiresAt(tokens) - now <= skewMs
}
