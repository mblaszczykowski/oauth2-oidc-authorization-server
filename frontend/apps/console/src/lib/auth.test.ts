import { describe, expect, it } from 'vitest'
import { accessTokenExpiresAt, isAccessTokenExpiring, type TokenSet } from '@oauth-server/shared/oauth'

/** The console's whole session gate — pre-flight renewal, the proactive timer that keeps
 *  the SSE stream alive — rests on this arithmetic, and it is the one part of auth.ts that
 *  can be exercised without a browser. */
function tokenSet(overrides: Partial<TokenSet> = {}): TokenSet {
  return {
    access_token: 'header.payload.signature',
    token_type: 'Bearer',
    expires_in: 600,
    scope: 'openid profile admin',
    obtainedAt: 1_000_000,
    ...overrides,
  }
}

describe('access token lifetime', () => {
  it('expires relative to when the token was received, not when it was issued', () => {
    // obtainedAt is set client-side on arrival: a server-side `iat` would drift with the
    // browser clock and make a valid token look expired (or vice versa).
    expect(accessTokenExpiresAt(tokenSet())).toBe(1_000_000 + 600_000)
  })

  it('treats a token inside the skew window as already expiring', () => {
    const tokens = tokenSet()
    const expiry = accessTokenExpiresAt(tokens)
    expect(isAccessTokenExpiring(tokens, expiry - 31_000, 30_000)).toBe(false)
    // 29s of validity left is not enough to be worth sending — the request would race
    // its own expiry and come back as a 401 indistinguishable from a real refusal.
    expect(isAccessTokenExpiring(tokens, expiry - 29_000, 30_000)).toBe(true)
    expect(isAccessTokenExpiring(tokens, expiry + 1, 30_000)).toBe(true)
  })
})
