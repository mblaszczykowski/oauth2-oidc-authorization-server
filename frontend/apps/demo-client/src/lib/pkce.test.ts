import { describe, expect, it } from 'vitest'
import { deriveCodeChallenge, generateCodeVerifier, generateOpaqueValue } from '@oauth-server/shared/pkce'

describe('PKCE', () => {
  it('generates a verifier compliant with RFC 7636 §4.1', () => {
    const verifier = generateCodeVerifier()
    // 43–128 characters from the unreserved alphabet; base64url of 32 bytes yields exactly 43.
    expect(verifier.length).toBeGreaterThanOrEqual(43)
    expect(verifier.length).toBeLessThanOrEqual(128)
    expect(verifier).toMatch(/^[A-Za-z0-9\-._~]+$/)
  })

  it('does not repeat the verifier', () => {
    expect(generateCodeVerifier()).not.toEqual(generateCodeVerifier())
    expect(generateOpaqueValue()).not.toEqual(generateOpaqueValue())
  })

  it('matches the RFC 7636 Appendix B test vector', async () => {
    // If this vector passes, the S256 implementation is proven correct.
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
    await expect(deriveCodeChallenge(verifier)).resolves.toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
  })
})
