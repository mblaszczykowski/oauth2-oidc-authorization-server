import { isRecord, parseTokenSet, type TokenSet } from './oauth'
export interface StorageKeys {
  tokens: string
  verifier: string
  state: string
  nonce: string
}
export interface Handshake {
  verifier: string
  state: string
  nonce: string
}
export interface HandshakeSnapshot {
  verifier: string | null
  state: string | null
  nonce: string | null
}
export interface TokenStorage {
  saveTokens(tokens: TokenSet): void
  loadTokens(): TokenSet | null
  clearTokens(): void
  saveHandshake(handshake: Handshake): void
  loadHandshake(): HandshakeSnapshot
  clearHandshake(): void
}
export function createSessionTokenStorage(keys: StorageKeys): TokenStorage {
  const handshakeKey = `${keys.verifier}_handshake`
  function remove(key: string) {
    try {
      sessionStorage.removeItem(key)
    } catch {
      /* Storage may be blocked. */
    }
  }
  return {
    saveTokens(tokens) {
      sessionStorage.setItem(keys.tokens, JSON.stringify(parseTokenSet(tokens, undefined, tokens.obtainedAt)))
    },
    loadTokens() {
      try {
        const raw = sessionStorage.getItem(keys.tokens)
        if (!raw) return null
        const value: unknown = JSON.parse(raw)
        if (!isRecord(value) || typeof value.obtainedAt !== 'number') throw new Error('Invalid stored session')
        return parseTokenSet(value, undefined, value.obtainedAt)
      } catch {
        remove(keys.tokens)
        return null
      }
    },
    clearTokens() {
      remove(keys.tokens)
    },
    saveHandshake(handshake) {
      sessionStorage.setItem(handshakeKey, JSON.stringify({ ...handshake, createdAt: Date.now() }))
    },
    loadHandshake() {
      const empty = { verifier: null, state: null, nonce: null }
      try {
        const value: unknown = JSON.parse(sessionStorage.getItem(handshakeKey) ?? 'null')
        if (
          !isRecord(value) ||
          typeof value.createdAt !== 'number' ||
          value.createdAt > Date.now() ||
          Date.now() - value.createdAt > 600000 ||
          !['verifier', 'state', 'nonce'].every((key) => typeof value[key] === 'string' && value[key])
        )
          return empty
        return { verifier: value.verifier as string, state: value.state as string, nonce: value.nonce as string }
      } catch {
        return empty
      }
    },
    clearHandshake() {
      ;[handshakeKey, keys.verifier, keys.state, keys.nonce].forEach(remove)
    },
  }
}
