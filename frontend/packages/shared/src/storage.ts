import type { TokenSet } from './oauth'

/**
 * The keys stay per-app rather than being hard-coded here. The console and the demo
 * client are different clients holding tokens with different scopes, and while today
 * they sit on different origins (5173 / 5174) — so sessionStorage keeps them apart
 * anyway — putting both behind the same key would silently hand the demo client's
 * user-scoped token to the admin console the moment anyone served them from one origin.
 */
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

/** What is actually recoverable after the redirect — any of it may be gone. */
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

/**
 * sessionStorage, not localStorage: tab-scoped, cleared on close, no persistence across
 * tabs. Still readable via XSS — the production answer is a BFF with an httpOnly cookie,
 * or in-memory tokens with silent refresh. Out of scope for this project, and documented
 * as a deliberate trade-off in both apps' READMEs.
 */
export function createSessionTokenStorage(keys: StorageKeys): TokenStorage {
  return {
    saveTokens(tokens) {
      sessionStorage.setItem(keys.tokens, JSON.stringify(tokens))
    },

    /**
     * `JSON.parse` returns `any`, so assigning it straight to TokenSet was an UNCHECKED
     * cast — and sessionStorage can hold anything: a previous schema version, something a
     * browser extension wrote, or plain corruption. This runs inside a useState
     * initializer with no error boundary above it, so a throw here crashed the whole app
     * on first render. We narrow the type and fail safe instead, exactly like jwt.ts's
     * parseObject.
     */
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
