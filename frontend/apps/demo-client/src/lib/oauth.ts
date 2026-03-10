import {
  buildAuthorizeUrl as buildAuthorizeUrlFor,
  fetchUserInfo as fetchUserInfoFor,
  refreshTokens as refreshTokensFor,
  revokeSession as revokeSessionFor,
  type OAuthClientConfig,
  type TokenSet,
  type UserInfo,
} from '@oauth-server/shared/oauth'
import { storage } from './storage'

// "Acme Notes" is a fictional third-party application — demo-client is a PUBLIC client
// (no client_secret, since one can't be safely kept in SPA code), which is why PKCE is
// the only defense here against authorization code interception (ADR-0004).
export const AUTH_SERVER: string = import.meta.env.VITE_AUTH_SERVER ?? 'http://localhost:8080'
export const CLIENT_ID: string = import.meta.env.VITE_CLIENT_ID ?? 'demo-client'
export const REDIRECT_URI: string = import.meta.env.VITE_REDIRECT_URI ?? 'http://localhost:5174/callback'
export const SCOPE = 'openid profile email'

/** The one thing that makes this app *this* client; the flow itself lives in the shared
 *  package, because the console runs the identical handshake as a different client. */
export const CLIENT_CONFIG: OAuthClientConfig = {
  authServer: AUTH_SERVER,
  clientId: CLIENT_ID,
  redirectUri: REDIRECT_URI,
  scope: SCOPE,
}

export { OAuthApiError } from '@oauth-server/shared/oauth'
export type { TokenSet, UserInfo } from '@oauth-server/shared/oauth'

export function buildAuthorizeUrl(): Promise<string> {
  return buildAuthorizeUrlFor(CLIENT_CONFIG, storage)
}

export function refreshTokens(refreshToken: string): Promise<TokenSet> {
  return refreshTokensFor(CLIENT_CONFIG, refreshToken)
}

export function fetchUserInfo(accessToken: string): Promise<UserInfo> {
  return fetchUserInfoFor(CLIENT_CONFIG, accessToken)
}

export function revokeSession(tokens: TokenSet): Promise<PromiseSettledResult<void>[]> {
  return revokeSessionFor(CLIENT_CONFIG, tokens)
}
