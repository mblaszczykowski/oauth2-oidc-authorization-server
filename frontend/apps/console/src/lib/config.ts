import { type OAuthClientConfig } from '@oauth-server/shared/oauth'
import { createSessionTokenStorage } from '@oauth-server/shared/storage'
export const AUTH_SERVER: string = import.meta.env.VITE_AUTH_SERVER ?? 'http://localhost:8080'
export const CLIENT_CONFIG: OAuthClientConfig = {
  authServer: AUTH_SERVER,
  clientId: import.meta.env.VITE_CONSOLE_CLIENT_ID ?? 'console-client',
  redirectUri: import.meta.env.VITE_CONSOLE_REDIRECT_URI ?? 'http://localhost:5173/callback',
  scope: 'openid profile admin',
}
export const storage = createSessionTokenStorage({
  tokens: 'console_tokens',
  verifier: 'console_pkce_verifier',
  state: 'console_oauth_state',
  nonce: 'console_oidc_nonce',
})
