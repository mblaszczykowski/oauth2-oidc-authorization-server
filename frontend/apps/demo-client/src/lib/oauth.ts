import { decodeJwt } from './jwt'
import { deriveCodeChallenge, generateCodeVerifier, generateOpaqueValue } from './pkce'

// "Acme Notes" is a fictional third-party application — demo-client is a PUBLIC client
// (no client_secret, since one can't be safely kept in SPA code), which is why PKCE is
// the only defense here against authorization code interception (ADR-0004).
export const AUTH_SERVER = import.meta.env.VITE_AUTH_SERVER ?? 'http://localhost:8080'
export const CLIENT_ID = import.meta.env.VITE_CLIENT_ID ?? 'demo-client'
export const REDIRECT_URI = import.meta.env.VITE_REDIRECT_URI ?? 'http://localhost:5174/callback'
export const SCOPE = 'openid profile email'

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

async function parseErrorOrThrow(res: Response): Promise<never> {
  const body = await res.json().catch(() => ({}))
  throw new OAuthApiError(body.error ?? 'unknown_error', body.error_description ?? res.statusText)
}

export async function buildAuthorizeUrl(): Promise<string> {
  const verifier = generateCodeVerifier()
  const challenge = await deriveCodeChallenge(verifier)
  const state = generateOpaqueValue()
  const nonce = generateOpaqueValue()

  sessionStorage.setItem('pkce_verifier', verifier)
  sessionStorage.setItem('oauth_state', state)
  // The nonce used to be generated and sent, but never stored anywhere — so it could
  // never be checked against the ID Token. The server faithfully echoes it through to
  // the claim; the client simply never looked (OIDC Core §3.1.3.7).
  sessionStorage.setItem('oidc_nonce', nonce)

  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: SCOPE,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  })
  return `${AUTH_SERVER}/authorize?${params.toString()}`
}

async function requestTokens(body: URLSearchParams): Promise<TokenSet> {
  const res = await fetch(`${AUTH_SERVER}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  })
  if (!res.ok) await parseErrorOrThrow(res)
  const json = await res.json()
  return { ...json, obtainedAt: Date.now() }
}

export function exchangeCodeForTokens(code: string, verifier: string): Promise<TokenSet> {
  return requestTokens(
    new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    }),
  )
}

export function refreshTokens(refreshToken: string): Promise<TokenSet> {
  return requestTokens(
    new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: CLIENT_ID,
    }),
  )
}

export interface UserInfo {
  sub: string
  preferred_username?: string
  email?: string
  email_verified?: boolean
}

export async function fetchUserInfo(accessToken: string): Promise<UserInfo> {
  const res = await fetch(`${AUTH_SERVER}/userinfo`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  })
  // Via parseErrorOrThrow, same as /token: the server returns {error, error_description}
  // per RFC 6749 here too, and the previous version discarded them and left a bare
  // HTTP 401.
  if (!res.ok) await parseErrorOrThrow(res)
  return res.json()
}

/**
 * Client-side ID Token validation. We do NOT verify the signature, which is compliant
 * with OIDC Core §3.1.3.7: the token arrived directly from the token endpoint over TLS,
 * so the channel is trusted. The claims, however, must be checked — and the client used
 * to check none of them.
 */
export function validateIdToken(idToken: string, expectedNonce: string | null): void {
  const claims = decodeJwt(idToken)?.payload
  if (!claims) throw new Error('ID token is unreadable')
  if (claims.iss !== AUTH_SERVER) throw new Error('ID token: unexpected issuer')

  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
  if (!audience.includes(CLIENT_ID)) throw new Error('ID token: unexpected audience')

  if (typeof claims.exp !== 'number' || claims.exp * 1000 <= Date.now()) {
    throw new Error('ID token has expired')
  }
  if (expectedNonce !== null && claims.nonce !== expectedNonce) {
    throw new Error('ID token: nonce does not match the request (possible replay)')
  }
}

export async function revokeToken(token: string): Promise<void> {
  await fetch(`${AUTH_SERVER}/token/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token, client_id: CLIENT_ID }),
  })
}

/** Logout revokes BOTH tokens. Previously only the refresh token was revoked, while the
 *  access token JWT kept working for its full 10-minute TTL — despite the "logged out
 *  server-side" message. The server has supported access-token revocation (jti
 *  blacklist) from the start. */
export function revokeSession(tokens: TokenSet): Promise<PromiseSettledResult<void>[]> {
  return Promise.allSettled([
    tokens.refresh_token ? revokeToken(tokens.refresh_token) : Promise.resolve(),
    revokeToken(tokens.access_token),
  ])
}
