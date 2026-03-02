import { describe, expect, it } from 'vitest'
import { decodeJwt } from './jwt'

/** base64url bez paddingu, tak jak w prawdziwym JWT. Kodujemy przez UTF-8, bo btoa()
 *  przyjmuje wyłącznie Latin-1 — a JWT-y niosą claimy w pełnym Unicode. */
function b64url(value: string): string {
  const bytes = new TextEncoder().encode(value)
  const binary = Array.from(bytes, (b) => String.fromCharCode(b)).join('')
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

describe('decodeJwt', () => {
  it('dekoduje poprawny token', () => {
    const token = `${b64url('{"alg":"RS256"}')}.${b64url('{"sub":"user-1"}')}.sig`
    expect(decodeJwt(token)).toEqual({
      header: { alg: 'RS256' },
      payload: { sub: 'user-1' },
      signatureB64: 'sig',
    })
  })

  it('zwraca null dla payloadu będącego literałem null zamiast rzucać', () => {
    // Regresja: JSON.parse("null") przechodzi przez try/catch, a Object.entries(null) rzuca —
    // trzyczęściowy token z poprawnym base64url i poprawnym JSON wywracał całą konsolę
    // na biały ekran, bo nigdzie nie ma error boundary.
    expect(decodeJwt(`${b64url('null')}.${b64url('null')}.sig`)).toBeNull()
  })

  it('zwraca null dla payloadu będącego tablicą albo liczbą', () => {
    expect(decodeJwt(`${b64url('[]')}.${b64url('[]')}.sig`)).toBeNull()
    expect(decodeJwt(`${b64url('1')}.${b64url('2')}.sig`)).toBeNull()
  })

  it('zwraca null dla tokenów o złej liczbie części', () => {
    expect(decodeJwt('a.b')).toBeNull()
    expect(decodeJwt('a.b.c.d')).toBeNull()
    expect(decodeJwt('')).toBeNull()
    expect(decodeJwt('nieprzezroczysty-refresh-token')).toBeNull()
  })

  it('zwraca null dla niepoprawnego base64 i niepoprawnego JSON', () => {
    expect(decodeJwt('!!!.!!!.sig')).toBeNull()
    expect(decodeJwt(`${b64url('{')}.${b64url('{')}.sig`)).toBeNull()
  })

  it('radzi sobie z UTF-8 wielobajtowym w claimach', () => {
    const token = `${b64url('{"alg":"RS256"}')}.${b64url('{"name":"Zażółć gęślą jaźń"}')}.sig`
    expect(decodeJwt(token)?.payload.name).toBe('Zażółć gęślą jaźń')
  })
})
