import type { OAuthClientConfig } from '@oauth-server/shared/oauth'
import { createSessionTokenStorage } from '@oauth-server/shared/storage'

export const AUTH_SERVER: string = import.meta.env.VITE_AUTH_SERVER ?? 'http://localhost:8080'

/**
 * The console is an OAuth client of the very server it administers: a PUBLIC client with
 * PKCE, exactly like the demo client, differing only in who it asks to log in and what it
 * asks for. The `admin` scope is what /admin/** checks for on top of the user's ADMIN
 * role — scope alone is not authorization here, it only narrows what this client may ask
 * an already-privileged user to delegate.
 */
export const CLIENT_CONFIG: OAuthClientConfig = {
  authServer: AUTH_SERVER,
  clientId: import.meta.env.VITE_CONSOLE_CLIENT_ID ?? 'console-client',
  redirectUri: import.meta.env.VITE_CONSOLE_REDIRECT_URI ?? 'http://localhost:5173/callback',
  scope: 'openid profile admin',
}

/** Console-only keys: an admin token must never land in the slot the demo client reads. */
export const storage = createSessionTokenStorage({
  tokens: 'console_tokens',
  verifier: 'console_pkce_verifier',
  state: 'console_oauth_state',
  nonce: 'console_oidc_nonce',
})
