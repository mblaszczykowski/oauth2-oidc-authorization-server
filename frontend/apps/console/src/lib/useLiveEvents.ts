import { useEffect, useState } from 'react'
import { ADMIN_EVENTS_URL } from './api'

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

  useEffect(() => {
    const source = new EventSource(ADMIN_EVENTS_URL)

    source.onopen = () => setConnected(true)
    source.onerror = () => setConnected(false)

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
  }, [maxEvents])

  return { events, connected }
}
