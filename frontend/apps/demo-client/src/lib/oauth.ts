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
export const AUTH_SERVER: string = import.meta.env.VITE_AUTH_SERVER ?? 'http://localhost:8080'
export const CLIENT_ID: string = import.meta.env.VITE_CLIENT_ID ?? 'demo-client'
export const REDIRECT_URI: string = import.meta.env.VITE_REDIRECT_URI ?? 'http://localhost:5174/callback'
export const SCOPE = 'openid profile email'
export const CLIENT_CONFIG: OAuthClientConfig = {
  authServer: AUTH_SERVER,
  clientId: CLIENT_ID,
  redirectUri: REDIRECT_URI,
  scope: SCOPE,
}
export { OAuthApiError } from '@oauth-server/shared/oauth'
export type { TokenSet, UserInfo } from '@oauth-server/shared/oauth'
export function buildAuthorizeUrl(isCurrent?: () => boolean): Promise<string> {
  return buildAuthorizeUrlFor(CLIENT_CONFIG, storage, isCurrent)
}
export function refreshTokens(refreshToken: string, previous?: TokenSet): Promise<TokenSet> {
  return refreshTokensFor(CLIENT_CONFIG, refreshToken, previous)
}
export function fetchUserInfo(accessToken: string, expectedSubject: string): Promise<UserInfo> {
  return fetchUserInfoFor(CLIENT_CONFIG, accessToken, expectedSubject)
}
export function revokeSession(tokens: TokenSet): Promise<PromiseSettledResult<void>[]> {
  return revokeSessionFor(CLIENT_CONFIG, tokens)
}
