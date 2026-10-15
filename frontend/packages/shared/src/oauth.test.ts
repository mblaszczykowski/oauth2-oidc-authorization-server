import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import {
  buildAuthorizeUrl,
  completeAuthorization,
  fetchUserInfo,
  parseTokenSet,
  preserveAccessOnlySession,
  refreshTokens,
  revokeSession,
  validateClientConfig,
  validateIdToken,
  type TokenSet,
} from './oauth'
import { createSessionTokenStorage } from './storage'
import { SseParser } from './sse'
import { SessionGeneration } from './sessionGeneration'
const config = {
  authServer: 'https://auth.example',
  clientId: 'client',
  redirectUri: 'https://app.example/callback',
  scope: 'openid profile',
}
const keys = { tokens: 'tokens', verifier: 'verifier', state: 'state', nonce: 'nonce' }
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })
const tokenBody = {
  access_token: 'access',
  refresh_token: 'refresh',
  token_type: 'Bearer',
  expires_in: 600,
  scope: 'openid profile',
}
const claims = () => ({
  iss: config.authServer,
  aud: config.clientId,
  sub: 'subject',
  iat: Math.floor(Date.now() / 1000),
  exp: Math.floor(Date.now() / 1000) + 600,
  nonce: 'nonce',
})
function jwt(payload: Record<string, unknown>, alg = 'RS256') {
  return `${btoa(JSON.stringify({ alg })).replace(/=/g, '')}.${btoa(JSON.stringify(payload)).replace(/=/g, '')}.signature`
}
function storage() {
  return createSessionTokenStorage(keys)
}
function previous(): TokenSet {
  return { ...tokenBody, obtainedAt: Date.now(), id_token: jwt(claims()) }
}
beforeEach(() => {
  const values = new Map<string, string>()
  vi.stubGlobal('sessionStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
  })
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})
describe('token contracts and identity', () => {
  it.each([
    null,
    {},
    { ...tokenBody, access_token: '' },
    { ...tokenBody, expires_in: NaN },
    { ...tokenBody, expires_in: -1 },
    { ...tokenBody, token_type: 'Other' },
    { ...tokenBody, refresh_token: 12 },
  ])('rejects invalid token response %j', (value) => {
    expect(() => parseTokenSet(value)).toThrow()
  })
  it('uses the requested scope only when the endpoint omits it', () => {
    expect(parseTokenSet({ ...tokenBody, scope: undefined }, 'openid').scope).toBe('openid')
  })
  it.each([
    { sub: undefined },
    { iat: undefined },
    { exp: 0 },
    { nonce: 'other' },
    { iss: 'https://other.example' },
    { aud: ['client', 'untrusted'] },
    { azp: 'other' },
  ])('rejects invalid ID claims %j', (patch) => {
    expect(() => validateIdToken(config, jwt({ ...claims(), ...patch }), 'nonce')).toThrow()
  })
  it('rejects an unexpected signing algorithm', () =>
    expect(() => validateIdToken(config, jwt(claims(), 'none'), 'nonce')).toThrow())
  it('validates and saves a complete OpenID callback', async () => {
    storage().saveHandshake({ verifier: 'verifier', state: 'state', nonce: 'nonce' })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ ...tokenBody, id_token: jwt(claims()) })))
    const result = await completeAuthorization(config, storage(), new URLSearchParams({ state: 'state', code: 'code' }))
    expect(storage().loadTokens()).toEqual(result)
    expect(storage().loadHandshake().state).toBeNull()
  })
  it('does not save a callback result after its page is closed', async () => {
    storage().saveHandshake({ verifier: 'verifier', state: 'state', nonce: 'nonce' })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ ...tokenBody, id_token: jwt(claims()) })))
    await expect(
      completeAuthorization(config, storage(), new URLSearchParams({ state: 'state', code: 'code' }), () => false),
    ).rejects.toThrow('closed')
    expect(storage().loadTokens()).toBeNull()
  })
  it('consumes a matching callback transaction before the network request finishes', async () => {
    storage().saveHandshake({ verifier: 'verifier', state: 'state', nonce: 'nonce' })
    let resolve!: (response: Response) => void
    const fetch = vi.fn(
      () =>
        new Promise<Response>((done) => {
          resolve = done
        }),
    )
    vi.stubGlobal('fetch', fetch)
    const request = completeAuthorization(config, storage(), new URLSearchParams({ state: 'state', code: 'code' }))
    await expect(
      completeAuthorization(config, storage(), new URLSearchParams({ state: 'state', code: 'code' })),
    ).rejects.toThrow('state')
    resolve(response({ ...tokenBody, id_token: jwt(claims()) }))
    await request
    expect(fetch).toHaveBeenCalledTimes(1)
  })
  it('rejects a missing ID token and consumes the failed transaction', async () => {
    storage().saveHandshake({ verifier: 'verifier', state: 'state', nonce: 'nonce' })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(tokenBody)))
    await expect(
      completeAuthorization(config, storage(), new URLSearchParams({ state: 'state', code: 'code' })),
    ).rejects.toThrow('ID token')
    expect(storage().loadTokens()).toBeNull()
    expect(storage().loadHandshake().state).toBeNull()
  })
  it('checks state before accepting authorization errors', async () => {
    storage().saveHandshake({ verifier: 'verifier', state: 'state', nonce: 'nonce' })
    await expect(
      completeAuthorization(config, storage(), new URLSearchParams({ state: 'other', error: 'access_denied' })),
    ).rejects.toThrow('state')
    expect(storage().loadHandshake().state).toBe('state')
    await expect(
      completeAuthorization(config, storage(), new URLSearchParams({ state: 'state', error: 'access_denied' })),
    ).rejects.toMatchObject({ code: 'access_denied' })
    expect(storage().loadHandshake().state).toBeNull()
  })
  it('preserves the profile and refresh token when refresh omits optional fields', async () => {
    const old = previous()
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(response({ ...tokenBody, refresh_token: undefined, scope: undefined })),
    )
    expect(await refreshTokens(config, 'refresh', old)).toMatchObject({
      id_token: old.id_token,
      refresh_token: 'refresh',
      scope: old.scope,
    })
  })
  it('rejects an identity switch on refresh', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(response({ ...tokenBody, id_token: jwt({ ...claims(), sub: 'other' }) })),
    )
    await expect(refreshTokens(config, 'refresh', previous())).rejects.toThrow('identity')
  })
  it.each([{ sub: 'other' }, { sub: 'subject', email_verified: 'yes' }, {}])(
    'rejects mismatched or malformed UserInfo %j',
    async (value) => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(value)))
      await expect(fetchUserInfo(config, 'access', 'subject')).rejects.toThrow('UserInfo')
    },
  )
  it('accepts a profile for the signed-in subject', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ sub: 'subject', email_verified: true })))
    expect(await fetchUserInfo(config, 'access', 'subject')).toMatchObject({ sub: 'subject' })
  })
  it.each([400, 429, 500])('does not report HTTP %i revocation as success', async (status) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ error: 'server_error' }, status)))
    expect((await revokeSession(config, previous())).map((result) => result.status)).toEqual(['rejected', 'rejected'])
  })
})
describe('storage and handshake', () => {
  it('persists only access and identity metadata after an uncertain refresh', () => {
    const current = previous()
    storage().saveTokens(current)
    const result = preserveAccessOnlySession(storage(), current)
    expect(result.refresh_token).toBeUndefined()
    expect(storage().loadTokens()?.refresh_token).toBeUndefined()
    expect(storage().loadTokens()?.access_token).toBe(current.access_token)
    expect(storage().loadTokens()?.id_token).toBe(current.id_token)
  })
  it('removes malformed stored token objects', () => {
    sessionStorage.setItem(keys.tokens, '{}')
    expect(storage().loadTokens()).toBeNull()
    expect(sessionStorage.getItem(keys.tokens)).toBeNull()
  })
  it('does not crash bootstrap when storage is blocked', () => {
    vi.stubGlobal('sessionStorage', {
      getItem: () => {
        throw new Error('blocked')
      },
      removeItem: () => {
        throw new Error('blocked')
      },
    })
    expect(storage().loadTokens()).toBeNull()
    expect(storage().loadHandshake().state).toBeNull()
    expect(() => storage().clearTokens()).not.toThrow()
  })
  it('expires an atomic handshake after ten minutes', () => {
    vi.useFakeTimers()
    storage().saveHandshake({ verifier: 'v', state: 's', nonce: 'n' })
    expect(storage().loadHandshake()).toEqual({ verifier: 'v', state: 's', nonce: 'n' })
    vi.advanceTimersByTime(600001)
    expect(storage().loadHandshake().state).toBeNull()
  })
  it('builds a PKCE authorization URL with a stored nonce and state', async () => {
    const url = new URL(await buildAuthorizeUrl(config, storage()))
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
    expect(url.searchParams.get('state')).toBe(storage().loadHandshake().state)
    expect(url.searchParams.get('nonce')).toBe(storage().loadHandshake().nonce)
  })
  it('requires HTTPS outside loopback', () => {
    expect(() => validateClientConfig({ ...config, authServer: 'http://auth.example' })).toThrow('HTTPS')
    expect(() => validateClientConfig({ ...config, authServer: 'http://localhost:8080' })).not.toThrow()
  })
})
describe('stream and generation lifecycle', () => {
  it('parses CRLF framing split across network chunks and ignores heartbeats', () => {
    const parser = new SseParser()
    expect(parser.push(':heartbeat\r\n\r')).toEqual([])
    expect(parser.push('\nevent: TOKEN_ISSUED\r\ndata: {"type":"TOKEN_ISSUED"}\r\n\r')).toEqual([])
    expect(parser.push('\n')).toEqual([{ event: 'TOKEN_ISSUED', data: '{"type":"TOKEN_ISSUED"}' }])
  })
  it('supports multiple data lines and consecutive events', () => {
    expect(new SseParser().push('data: a\ndata: b\n\ndata: c\n\n')).toEqual([
      { event: 'message', data: 'a\nb' },
      { event: 'message', data: 'c' },
    ])
  })
  it('invalidates pending operation generations', () => {
    const generation = new SessionGeneration()
    const old = generation.current()
    generation.invalidate()
    expect(generation.isCurrent(old)).toBe(false)
  })
})
