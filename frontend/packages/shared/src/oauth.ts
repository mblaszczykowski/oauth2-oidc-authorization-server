import { decodeJwt } from './jwt'
import { deriveCodeChallenge, generateCodeVerifier, generateOpaqueValue } from './pkce'
import type { TokenStorage } from './storage'

/**
 * Authorization Code Flow + PKCE for a PUBLIC client — no client_secret anywhere, since
 * one can't be safely kept in SPA code, which is why PKCE is the only defense here
 * against authorization code interception (ADR-0004).
 * <p>
 * Everything below is parameterized by the caller's config rather than reading env vars
 * itself: the admin console and the demo client are two DIFFERENT clients of the same
 * server (different client_id, redirect_uri and scopes), and hard-coding one app's
 * identity into the shared flow is exactly what would force the next app to copy-paste
 * the whole file again.
 */
export interface OAuthClientConfig {
  /** Also the expected `iss` of an ID Token, so it must be the issuer URL, not a proxy alias. */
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

/** An {error, error_description} response from the server, per RFC 6749 §5.2. */
export class OAuthApiError extends Error {
  code: string

  constructor(code: string, message: string) {
    super(message)
    this.code = code
  }
}

/** A failure the client itself detected — a mismatched `state`, a lost verifier, a bad
 *  ID Token claim — i.e. one that never reached the server. */
export class OAuthFlowError extends Error {}

/** Single place that turns any thrown value into something showable in the UI, so error
 *  rendering doesn't drift between the two apps. */
export function describeOAuthError(error: unknown): string {
  if (error instanceof OAuthApiError) return `${error.code} — ${error.message}`
  if (error instanceof OAuthFlowError) return error.message
  return String(error)
}

async function parseErrorOrThrow(res: Response): Promise<never> {
  const body = await res.json().catch(() => ({}))
  throw new OAuthApiError(body.error ?? 'unknown_error', body.error_description ?? res.statusText)
}

/**
 * `res.json()` returns `any`, so returning it straight as a TokenSet was an UNCHECKED
 * cast. It survived in the demo client because a broken body only produced odd-looking
 * output; the console builds its whole session gate on `access_token` and `expires_in`,
 * where `undefined` would mean sending `Bearer undefined` on every admin call instead of
 * showing the login screen.
 */
function toTokenSet(value: unknown): TokenSet {
  const fields = value !== null && typeof value === 'object' ? (value as { access_token?: unknown }) : {}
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

  // The nonce used to be generated and sent, but never stored anywhere — so it could
  // never be checked against the ID Token. The server faithfully echoes it through to
  // the claim; the client simply never looked (OIDC Core §3.1.3.7).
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

export function exchangeCodeForTokens(
  config: OAuthClientConfig,
  code: string,
  verifier: string,
): Promise<TokenSet> {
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

/**
 * Completes the redirect back from /authorize: verifies what came back in the URL, then
 * exchanges the code. Split out of the callback component so the console and the demo
 * client can't drift on the security-relevant half of the flow — the `state` check in
 * particular is the only CSRF defense on this leg.
 */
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
  // !handshake.state: if both sides were null, the comparison would pass — and this is a
  // CSRF check, so a missing expected state must be a rejection, not a match.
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
export function validateIdToken(
  config: OAuthClientConfig,
  idToken: string,
  expectedNonce: string | null,
): void {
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

/** Logout revokes BOTH tokens. Previously only the refresh token was revoked, while the
 *  access token JWT kept working for its full 10-minute TTL — despite the "logged out
 *  server-side" message. The server has supported access-token revocation (jti
 *  blacklist) from the start. */
export function revokeSession(
  config: OAuthClientConfig,
  tokens: TokenSet,
): Promise<PromiseSettledResult<void>[]> {
  return Promise.allSettled([
    tokens.refresh_token ? revokeToken(config, tokens.refresh_token) : Promise.resolve(),
    revokeToken(config, tokens.access_token),
  ])
}

/** Wall-clock expiry of the access token, derived from when we received it. */
export function accessTokenExpiresAt(tokens: TokenSet): number {
  return tokens.obtainedAt + tokens.expires_in * 1000
}

/**
 * `skewMs` exists because a token that is technically still valid for two more seconds
 * is worthless: the request carrying it can easily arrive after it expires, and the
 * caller would see a 401 it can't distinguish from a real authorization failure.
 */
export function isAccessTokenExpiring(tokens: TokenSet, now: number, skewMs: number): boolean {
  return accessTokenExpiresAt(tokens) - now <= skewMs
}
