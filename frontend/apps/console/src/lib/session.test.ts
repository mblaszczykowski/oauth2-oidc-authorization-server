import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { TokenSet } from '@oauth-server/shared/oauth'
const memory = vi.hoisted(() => ({ tokens: null as TokenSet | null }))
vi.mock('./config', () => ({
  CLIENT_CONFIG: {
    authServer: 'https://auth.example',
    clientId: 'console-client',
    redirectUri: 'https://app.example/callback',
    scope: 'openid admin',
  },
  storage: {
    loadTokens: () => memory.tokens,
    saveTokens: (tokens: TokenSet) => {
      memory.tokens = tokens
    },
    clearTokens: () => {
      memory.tokens = null
    },
    clearHandshake: () => undefined,
  },
}))
const next = {
  access_token: 'new-access',
  refresh_token: 'new-refresh',
  token_type: 'Bearer',
  expires_in: 600,
  scope: 'openid admin',
}
beforeEach(() => {
  vi.resetModules()
  memory.tokens = {
    access_token: 'old-access',
    refresh_token: 'old-refresh',
    token_type: 'Bearer',
    expires_in: 10,
    scope: 'openid admin',
    obtainedAt: Date.now(),
  }
})
afterEach(() => vi.unstubAllGlobals())
describe('console asynchronous session operations', () => {
  it('never restores a session from a refresh completed after logout', async () => {
    let resolve!: (response: Response) => void
    vi.stubGlobal(
      'fetch',
      vi.fn(
        () =>
          new Promise<Response>((done) => {
            resolve = done
          }),
      ),
    )
    const auth = await import('./auth')
    const request = auth.renewAccessToken()
    auth.endSession()
    resolve(new Response(JSON.stringify(next)))
    expect(await request).toBeNull()
    expect(memory.tokens).toBeNull()
    expect(await auth.getAccessToken()).toBeNull()
  })
  it('deduplicates concurrent refreshes', async () => {
    let resolve!: (response: Response) => void
    const fetch = vi.fn(
      () =>
        new Promise<Response>((done) => {
          resolve = done
        }),
    )
    vi.stubGlobal('fetch', fetch)
    const auth = await import('./auth')
    const first = auth.renewAccessToken()
    const second = auth.renewAccessToken()
    expect(first).toBe(second)
    resolve(new Response(JSON.stringify(next)))
    expect(await first).toBe('new-access')
    expect(fetch).toHaveBeenCalledTimes(1)
  })
  it('preserves access but discards the uncertain refresh credential after a network failure', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('offline')))
    const auth = await import('./auth')
    await expect(auth.renewAccessToken()).rejects.toThrow('offline')
    expect(memory.tokens?.access_token).toBe('old-access')
    expect(memory.tokens?.refresh_token).toBeUndefined()
  })
  it('does not replay a refresh token when the previous network result is uncertain', async () => {
    const fetch = vi.fn().mockRejectedValue(new TypeError('offline'))
    vi.stubGlobal('fetch', fetch)
    const auth = await import('./auth')
    await expect(auth.renewAccessToken()).rejects.toThrow('offline')
    expect(await auth.getAccessToken()).toBe('old-access')
    await expect(auth.renewAccessToken()).rejects.toThrow('not be replayed')
    expect(fetch).toHaveBeenCalledTimes(1)
  })
  it('does not recover the old refresh credential when reloaded during a pending refresh', async () => {
    let resolve!: (response: Response) => void
    const fetch = vi.fn(
      () =>
        new Promise<Response>((done) => {
          resolve = done
        }),
    )
    vi.stubGlobal('fetch', fetch)
    const auth = await import('./auth')
    const pending = auth.renewAccessToken()
    expect(memory.tokens?.refresh_token).toBeUndefined()
    vi.resetModules()
    const reloaded = await import('./auth')
    expect(await reloaded.getAccessToken()).toBe('old-access')
    expect(fetch).toHaveBeenCalledTimes(1)
    // Finish the original request to verify that normal successful rotation still commits.
    resolve(new Response(JSON.stringify(next)))
    expect(await pending).toBe('new-access')
  })
  it('does not replay an uncertain refresh credential after reloading the app', async () => {
    const fetch = vi.fn().mockRejectedValue(new TypeError('offline'))
    vi.stubGlobal('fetch', fetch)
    const auth = await import('./auth')
    await expect(auth.renewAccessToken()).rejects.toThrow('offline')
    expect(memory.tokens?.refresh_token).toBeUndefined()
    vi.resetModules()
    const reloaded = await import('./auth')
    expect(await reloaded.getAccessToken()).toBe('old-access')
    expect(await reloaded.renewAccessToken()).toBeNull()
    expect(fetch).toHaveBeenCalledTimes(1)
  })
  it('clears a session only when refresh is definitively rejected', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 })),
    )
    const auth = await import('./auth')
    expect(await auth.renewAccessToken()).toBeNull()
    expect(memory.tokens).toBeNull()
  })
  it('clears local credentials before waiting for revocation', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => new Promise<Response>(() => undefined)),
    )
    const auth = await import('./auth')
    void auth.signOut()
    expect(memory.tokens).toBeNull()
    expect(await auth.getAccessToken()).toBeNull()
  })
})
