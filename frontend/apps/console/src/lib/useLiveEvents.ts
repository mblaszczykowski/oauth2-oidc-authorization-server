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
    ]
    const handler = (evt: MessageEvent) => {
      try {
        const payload = JSON.parse(evt.data) as LiveEvent
        setEvents((prev) => [payload, ...prev].slice(0, maxEvents))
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
