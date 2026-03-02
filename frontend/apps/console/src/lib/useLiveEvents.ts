import { useEffect, useState } from 'react'
import { AUTH_SERVER } from './api'

export interface LiveEvent {
  type: string
  at: string
  [key: string]: unknown
}

/** GET /admin/events (SSE) — Observer w backendzie (auth-flows) emituje AuthEvent, jeden
 *  z dwóch niezależnych słuchaczy (SseBroadcastListener) pcha go tutaj na żywo (plan.md §7). */
export function useLiveEvents(maxEvents = 30) {
  const [events, setEvents] = useState<LiveEvent[]>([])
  const [connected, setConnected] = useState(false)

  useEffect(() => {
    const source = new EventSource(`${AUTH_SERVER}/admin/events`)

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
        // ignoruj niepoprawny payload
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
