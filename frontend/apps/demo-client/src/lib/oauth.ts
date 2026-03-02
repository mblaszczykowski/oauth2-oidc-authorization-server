import { decodeJwt } from './jwt'
import { deriveCodeChallenge, generateCodeVerifier, generateOpaqueValue } from './pkce'

// "Acme Notes" to fikcyjna aplikacja trzecia strona — demo-client jest PUBLIC clientem
// (żadnego client_secret, bo nie da się go bezpiecznie trzymać w kodzie SPA) i dlatego
// PKCE jest tu jedyną obroną przed przechwyceniem authorization code (plan.md §6.1).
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
  // nonce był generowany i wysyłany, ale nigdzie nie zapamiętywany — więc nie dało się go
  // sprawdzić w ID Tokenie. Serwer uczciwie go przepisuje aż do claimu, klient po prostu
  // nigdy nie patrzył (OIDC Core §3.1.3.7).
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
  // Przez parseErrorOrThrow, tak jak /token: serwer zwraca tu {error, error_description}
  // zgodne z RFC 6749, a poprzednia wersja wyrzucała je i zostawiała gołe HTTP 401.
  if (!res.ok) await parseErrorOrThrow(res)
  return res.json()
}

/**
 * Walidacja ID Tokena po stronie klienta. Podpisu NIE sprawdzamy i jest to zgodne z
 * OIDC Core §3.1.3.7: token przyszedł bezpośrednio z token endpointu po TLS, więc kanał
 * jest zaufany. Claimy natomiast trzeba sprawdzić — a klient nie sprawdzał żadnego.
 */
export function validateIdToken(idToken: string, expectedNonce: string | null): void {
  const claims = decodeJwt(idToken)?.payload
  if (!claims) throw new Error('ID token jest nieczytelny')
  if (claims.iss !== AUTH_SERVER) throw new Error('ID token: nieoczekiwany issuer')

  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
  if (!audience.includes(CLIENT_ID)) throw new Error('ID token: nieoczekiwany audience')

  if (typeof claims.exp !== 'number' || claims.exp * 1000 <= Date.now()) {
    throw new Error('ID token wygasł')
  }
  if (expectedNonce !== null && claims.nonce !== expectedNonce) {
    throw new Error('ID token: nonce nie zgadza się z żądaniem (możliwy replay)')
  }
}

export async function revokeToken(token: string): Promise<void> {
  await fetch(`${AUTH_SERVER}/token/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token, client_id: CLIENT_ID }),
  })
}

/** Wylogowanie unieważnia OBA tokeny. Wcześniej odwoływany był tylko refresh token, a access
 *  token JWT działał dalej przez pełne 10 minut TTL — przy komunikacie "wylogowano po stronie
 *  serwera". Serwer od początku wspiera rewokację access tokena (blacklista jti). */
export function revokeSession(tokens: TokenSet): Promise<PromiseSettledResult<void>[]> {
  return Promise.allSettled([
    tokens.refresh_token ? revokeToken(tokens.refresh_token) : Promise.resolve(),
    revokeToken(tokens.access_token),
  ])
}
