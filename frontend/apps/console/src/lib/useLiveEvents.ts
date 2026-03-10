import { useEffect, useState } from 'react'
import { adminEventsUrl } from './api'
import { getAccessToken, useSession } from './auth'

export interface LiveEvent {
  type: string
  at: string
  [key: string]: unknown
}

/** GET /admin/events (SSE) — the backend's Observer (auth-flows) emits an AuthEvent; one
 *  of its independent listeners (SseBroadcastListener) pushes it here live to the admin
 *  dashboard. */
export function useLiveEvents(maxEvents = 30) {
  const [events, setEvents] = useState<LiveEvent[]>([])
  const [connected, setConnected] = useState(false)
  // The token is part of the URL, so it is part of the connection's identity: when a
  // refresh replaces it, this effect tears the stream down and opens a new one.
  const accessToken = useSession()?.accessToken

  useEffect(() => {
    if (!accessToken) return
    const source = new EventSource(adminEventsUrl(accessToken))

    source.onopen = () => setConnected(true)
    source.onerror = () => {
      setConnected(false)
      // EventSource retries by itself, but always to the URL it was BUILT with — so once
      // the token in that URL expires, native retry loops forever against something the
      // server will keep rejecting. getAccessToken() is a no-op while the token is still
      // good (a plain network blip stays the browser's problem) and renews when it isn't,
      // which changes `accessToken` and re-runs this effect with a fresh URL.
      void getAccessToken()
    }

    const eventTypes = [
      'TOKEN_ISSUED',
      'TOKEN_REVOKED',
      'REUSE_DETECTED',
      'LOGIN_FAILED',
      'LOGIN_SUCCEEDED',
      'CONSENT_GRANTED',
      'KEY_ROTATED',
      'KEY_RETIRED',
    ]
    const handler = (evt: MessageEvent) => {
      try {
        // JSON.parse returns `any`, so casting it straight to LiveEvent was an UNCHECKED
        // cast — `JSON.parse("5")` or `JSON.parse("[]")` would sail through and get
        // rendered as an event. We narrow the shape first, same as jwt.ts's parseObject,
        // and require at least a string `type` since every consumer keys off it.
        const value: unknown = JSON.parse(evt.data)
        if (
          value !== null &&
          typeof value === 'object' &&
          !Array.isArray(value) &&
          typeof (value as { type?: unknown }).type === 'string'
        ) {
          const payload = value as LiveEvent
          setEvents((prev) => [payload, ...prev].slice(0, maxEvents))
        }
      } catch {
        // ignore malformed payload
      }
    }
    eventTypes.forEach((type) => source.addEventListener(type, handler))

    return () => {
      eventTypes.forEach((type) => source.removeEventListener(type, handler))
      source.close()
    }
  }, [accessToken, maxEvents])

  return { events, connected }
}
