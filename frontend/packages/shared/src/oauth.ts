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
async function parseErrorOrThrow(res: Response): Promise<never> {
  const body = await res.json().catch(() => ({}))
  throw new OAuthApiError(body.error ?? 'unknown_error', body.error_description ?? res.statusText)
}
function toTokenSet(value: unknown): TokenSet {
  const fields =
    value !== null && typeof value === 'object'
      ? (value as {
          access_token?: unknown
        })
      : {}
  if (typeof fields.access_token !== 'string') {
    throw new OAuthApiError('invalid_response', 'The token endpoint returned a body without an access_token.')
  }
  return { ...(value as Omit<TokenSet, 'obtainedAt'>), obtainedAt: Date.now() }
}
export async function buildAuthorizeUrl(config: OAuthClientConfig, storage: TokenStorage): Promise<string> {
  const verifier = generateCodeVerifier()
  const challenge = await deriveCodeChallenge(verifier)
  const state = generateOpaqueValue()
  const nonce = generateOpaqueValue()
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
async function requestTokens(config: OAuthClientConfig, body: URLSearchParams): Promise<TokenSet> {
  const res = await fetch(`${config.authServer}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  })
  if (!res.ok) await parseErrorOrThrow(res)
  return toTokenSet(await res.json())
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
export function refreshTokens(config: OAuthClientConfig, refreshToken: string): Promise<TokenSet> {
  return requestTokens(
    config,
    new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: config.clientId,
    }),
  )
}
export async function completeAuthorization(
  config: OAuthClientConfig,
  storage: TokenStorage,
  params: URLSearchParams,
): Promise<TokenSet> {
  const errorParam = params.get('error')
  if (errorParam) {
    throw new OAuthApiError(errorParam, params.get('error_description') ?? '')
  }
  const code = params.get('code')
  const state = params.get('state')
  const handshake = storage.loadHandshake()
  if (!code || !handshake.verifier) {
    throw new OAuthFlowError('Missing "code" or lost code_verifier (did the session expire?).')
  }
  if (!handshake.state || state !== handshake.state) {
    throw new OAuthFlowError('Mismatched "state" — possible CSRF attempt, aborting login.')
  }
  try {
    const tokens = await exchangeCodeForTokens(config, code, handshake.verifier)
    if (tokens.id_token) {
      validateIdToken(config, tokens.id_token, handshake.nonce)
    }
    storage.saveTokens(tokens)
    storage.clearHandshake()
    return tokens
  } catch (e) {
    storage.clearHandshake()
    throw e
  }
}
export interface UserInfo {
  sub: string
  preferred_username?: string
  email?: string
  email_verified?: boolean
}
export async function fetchUserInfo(config: OAuthClientConfig, accessToken: string): Promise<UserInfo> {
  const res = await fetch(`${config.authServer}/userinfo`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  })
  if (!res.ok) await parseErrorOrThrow(res)
  return res.json()
}
export function validateIdToken(config: OAuthClientConfig, idToken: string, expectedNonce: string | null): void {
  const claims = decodeJwt(idToken)?.payload
  if (!claims) throw new OAuthFlowError('ID token is unreadable')
  if (claims.iss !== config.authServer) throw new OAuthFlowError('ID token: unexpected issuer')
  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
  if (!audience.includes(config.clientId)) throw new OAuthFlowError('ID token: unexpected audience')
  if (typeof claims.exp !== 'number' || claims.exp * 1000 <= Date.now()) {
    throw new OAuthFlowError('ID token has expired')
  }
  if (expectedNonce !== null && claims.nonce !== expectedNonce) {
    throw new OAuthFlowError('ID token: nonce does not match the request (possible replay)')
  }
}
export async function revokeToken(config: OAuthClientConfig, token: string): Promise<void> {
  await fetch(`${config.authServer}/token/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token, client_id: config.clientId }),
  })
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
