import { useEffect, useState } from 'react'
import { adminEventsUrl } from './api'
import { getAccessToken, useSession } from './auth'
export interface LiveEvent {
  type: string
  at: string
  [key: string]: unknown
}
export function useLiveEvents(maxEvents = 30) {
  const [events, setEvents] = useState<LiveEvent[]>([])
  const [connected, setConnected] = useState(false)
  const accessToken = useSession()?.accessToken
  useEffect(() => {
    if (!accessToken) return
    const source = new EventSource(adminEventsUrl(accessToken))
    source.onopen = () => setConnected(true)
    source.onerror = () => {
      setConnected(false)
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
        const value: unknown = JSON.parse(evt.data)
        if (
          value !== null &&
          typeof value === 'object' &&
          !Array.isArray(value) &&
          typeof (
            value as {
              type?: unknown
            }
          ).type === 'string'
        ) {
          const payload = value as LiveEvent
          setEvents((prev) => [payload, ...prev].slice(0, maxEvents))
        }
      } catch {}
    }
    eventTypes.forEach((type) => source.addEventListener(type, handler))
    return () => {
      eventTypes.forEach((type) => source.removeEventListener(type, handler))
      source.close()
    }
  }, [accessToken, maxEvents])
  return { events, connected }
}
