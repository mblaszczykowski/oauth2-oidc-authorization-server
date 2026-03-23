import type { TokenSet } from './oauth'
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
  return {
    saveTokens(tokens) {
      sessionStorage.setItem(keys.tokens, JSON.stringify(tokens))
    },
    loadTokens() {
      const raw = sessionStorage.getItem(keys.tokens)
      if (!raw) return null
      try {
        const value: unknown = JSON.parse(raw)
        if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
          return value as TokenSet
        }
        sessionStorage.removeItem(keys.tokens)
        return null
      } catch {
        sessionStorage.removeItem(keys.tokens)
        return null
      }
    },
    clearTokens() {
      sessionStorage.removeItem(keys.tokens)
    },
    saveHandshake(handshake) {
      sessionStorage.setItem(keys.verifier, handshake.verifier)
      sessionStorage.setItem(keys.state, handshake.state)
      sessionStorage.setItem(keys.nonce, handshake.nonce)
    },
    loadHandshake() {
      return {
        verifier: sessionStorage.getItem(keys.verifier),
        state: sessionStorage.getItem(keys.state),
        nonce: sessionStorage.getItem(keys.nonce),
      }
    },
    clearHandshake() {
      sessionStorage.removeItem(keys.verifier)
      sessionStorage.removeItem(keys.state)
      sessionStorage.removeItem(keys.nonce)
    },
  }
}
