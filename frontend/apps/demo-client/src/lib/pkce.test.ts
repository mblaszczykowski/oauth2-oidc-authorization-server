import { describe, expect, it } from 'vitest'
import { deriveCodeChallenge, generateCodeVerifier, generateOpaqueValue } from './pkce'

describe('PKCE', () => {
  it('generuje verifier zgodny z RFC 7636 §4.1', () => {
    const verifier = generateCodeVerifier()
    // 43–128 znaków z alfabetu unreserved; base64url 32 bajtów daje dokładnie 43.
    expect(verifier.length).toBeGreaterThanOrEqual(43)
    expect(verifier.length).toBeLessThanOrEqual(128)
    expect(verifier).toMatch(/^[A-Za-z0-9\-._~]+$/)
  })

  it('nie powtarza verifiera', () => {
    expect(generateCodeVerifier()).not.toEqual(generateCodeVerifier())
    expect(generateOpaqueValue()).not.toEqual(generateOpaqueValue())
  })

  it('zgadza się z wektorem testowym z RFC 7636 Appendix B', async () => {
    // Jeśli ten wektor przechodzi, implementacja S256 jest dowiedziona poprawna.
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
    await expect(deriveCodeChallenge(verifier)).resolves.toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
  })
})
