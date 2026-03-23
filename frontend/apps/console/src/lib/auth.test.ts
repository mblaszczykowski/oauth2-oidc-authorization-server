import { describe, expect, it } from 'vitest'
import { accessTokenExpiresAt, isAccessTokenExpiring, type TokenSet } from '@oauth-server/shared/oauth'
function tokenSet(overrides: Partial<TokenSet> = {}): TokenSet {
  return {
    access_token: 'header.payload.signature',
    token_type: 'Bearer',
    expires_in: 600,
    scope: 'openid profile admin',
    obtainedAt: 1000000,
    ...overrides,
  }
}
describe('access token lifetime', () => {
  it('expires relative to when the token was received, not when it was issued', () => {
    expect(accessTokenExpiresAt(tokenSet())).toBe(1000000 + 600000)
  })
  it('treats a token inside the skew window as already expiring', () => {
    const tokens = tokenSet()
    const expiry = accessTokenExpiresAt(tokens)
    expect(isAccessTokenExpiring(tokens, expiry - 31000, 30000)).toBe(false)
    expect(isAccessTokenExpiring(tokens, expiry - 29000, 30000)).toBe(true)
    expect(isAccessTokenExpiring(tokens, expiry + 1, 30000)).toBe(true)
  })
})
