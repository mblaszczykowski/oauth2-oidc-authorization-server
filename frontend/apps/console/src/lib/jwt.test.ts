import { describe, expect, it } from 'vitest'
import { CLAIM_DESCRIPTIONS, decodeJwt } from './jwt'

/** base64url without padding, just like a real JWT. We encode via UTF-8 because btoa()
 *  only accepts Latin-1 — and JWTs carry claims in full Unicode. */
function b64url(value: string): string {
  const bytes = new TextEncoder().encode(value)
  const binary = Array.from(bytes, (b) => String.fromCharCode(b)).join('')
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

describe('decodeJwt', () => {
  it('decodes a valid token', () => {
    const token = `${b64url('{"alg":"RS256"}')}.${b64url('{"sub":"user-1"}')}.sig`
    expect(decodeJwt(token)).toEqual({
      header: { alg: 'RS256' },
      payload: { sub: 'user-1' },
      signatureB64: 'sig',
    })
  })

  it('returns null for a payload that is the literal null instead of throwing', () => {
    // Regression: JSON.parse("null") sails through the try/catch, and Object.entries(null)
    // throws — a three-part token with valid base64url and valid JSON crashed the whole
    // console to a white screen, since there's no error boundary anywhere.
    expect(decodeJwt(`${b64url('null')}.${b64url('null')}.sig`)).toBeNull()
  })

  it('returns null for a payload that is an array or a number', () => {
    expect(decodeJwt(`${b64url('[]')}.${b64url('[]')}.sig`)).toBeNull()
    expect(decodeJwt(`${b64url('1')}.${b64url('2')}.sig`)).toBeNull()
  })

  it('returns null for tokens with the wrong number of parts', () => {
    expect(decodeJwt('a.b')).toBeNull()
    expect(decodeJwt('a.b.c.d')).toBeNull()
    expect(decodeJwt('')).toBeNull()
    expect(decodeJwt('opaque-refresh-token')).toBeNull()
  })

  it('returns null for invalid base64 and invalid JSON', () => {
    expect(decodeJwt('!!!.!!!.sig')).toBeNull()
    expect(decodeJwt(`${b64url('{')}.${b64url('{')}.sig`)).toBeNull()
  })

  it('handles multi-byte UTF-8 in claims', () => {
    const token = `${b64url('{"alg":"RS256"}')}.${b64url('{"name":"Zażółć gęślą jaźń"}')}.sig`
    expect(decodeJwt(token)?.payload.name).toBe('Zażółć gęślą jaźń')
  })
})

describe('CLAIM_DESCRIPTIONS', () => {
  it('has a non-empty English description for every documented standard claim', () => {
    const claims = ['iss', 'sub', 'aud', 'exp', 'iat', 'jti', 'nonce', 'scope', 'client_id', 'kid', 'alg', 'typ']
    for (const claim of claims) {
      expect(CLAIM_DESCRIPTIONS[claim]).toBeTruthy()
      expect(CLAIM_DESCRIPTIONS[claim].length).toBeGreaterThan(0)
    }
  })
})
