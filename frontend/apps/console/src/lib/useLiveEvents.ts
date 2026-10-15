import { useEffect, useState } from 'react'
import { SseParser } from '@oauth-server/shared/sse'
import { adminFetch } from './api'
import { useSession } from './auth'
export interface LiveEvent {
  type: string
  at: string
  [key: string]: unknown
}
export function useLiveEvents(maxEvents = 30) {
  const [events, setEvents] = useState<LiveEvent[]>([])
  const [connectedToken, setConnectedToken] = useState<string | null>(null)
  const [connectionError, setConnectionError] = useState<string | null>(null)
  const accessToken = useSession()?.accessToken
  useEffect(() => {
    if (!accessToken) return
    const controller = new AbortController()
    async function connect() {
      while (!controller.signal.aborted) {
        try {
          const response = await adminFetch('/admin/events', controller.signal)
          if (response.status === 403) {
            setConnectionError('You do not have permission to view the event stream.')
            return
          }
          if (!response.ok || !response.body || !response.headers.get('content-type')?.includes('text/event-stream'))
            throw new Error('Event stream unavailable')
          setConnectedToken(accessToken ?? null)
          setConnectionError(null)
          const reader = response.body.getReader()
          const decoder = new TextDecoder()
          const parser = new SseParser()
          try {
            while (!controller.signal.aborted) {
              const { value, done } = await reader.read()
              if (done) break
              for (const event of parser.push(decoder.decode(value, { stream: true }))) {
                try {
                  const payload: unknown = JSON.parse(event.data)
                  if (
                    payload &&
                    typeof payload === 'object' &&
                    'type' in payload &&
                    typeof payload.type === 'string' &&
                    'at' in payload &&
                    typeof payload.at === 'string'
                  ) {
                    setEvents((previous) => [payload as LiveEvent, ...previous].slice(0, maxEvents))
                  }
                } catch {
                  /* Ignore malformed individual events. */
                }
              }
            }
          } finally {
            await reader.cancel().catch(() => undefined)
            reader.releaseLock()
          }
        } catch {
          /* Reconnect after network errors; adminFetch handles session expiry. */
        }
        if (controller.signal.aborted) break
        setConnectedToken(null)
        await new Promise<void>((resolve) => {
          const onAbort = () => {
            clearTimeout(timer)
            resolve()
          }
          const timer = setTimeout(() => {
            controller.signal.removeEventListener('abort', onAbort)
            resolve()
          }, 3000)
          controller.signal.addEventListener('abort', onAbort, { once: true })
        })
      }
    }
    void connect()
    return () => controller.abort()
  }, [accessToken, maxEvents])
  return { events, connected: Boolean(accessToken) && connectedToken === accessToken, connectionError }
}
