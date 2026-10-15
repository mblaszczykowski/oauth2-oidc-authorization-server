import { useEffect, useRef, useState } from 'react'
import { fetchAuditLog, fetchClients, type AuditEventEntry, type ClientView } from '../lib/api'
import { useLiveEvents, type LiveEvent } from '../lib/useLiveEvents'
import { EventBadge } from '../components/EventBadge'
function describeEvent(e: LiveEvent): string {
  const parts: string[] = []
  if (typeof e.username === 'string') parts.push(e.username)
  if (typeof e.clientId === 'string') parts.push(e.clientId)
  if (typeof e.grantType === 'string') parts.push(`grant=${e.grantType}`)
  if (typeof e.newKid === 'string') parts.push(`kid=${e.newKid}`)
  if (typeof e.kid === 'string') parts.push(`kid=${e.kid}`)
  if (typeof e.familyId === 'string') parts.push(`family=${e.familyId.slice(0, 8)}…`)
  return parts.join(' · ')
}
export function DashboardPage() {
  const { events, connected, connectionError } = useLiveEvents()
  const [clients, setClients] = useState<ClientView[]>([])
  const [audit, setAudit] = useState<AuditEventEntry[]>([])
  const [clientsError, setClientsError] = useState<string | null>(null)
  const [auditError, setAuditError] = useState<string | null>(null)
  const [clientsLoaded, setClientsLoaded] = useState(false)
  const [auditLoaded, setAuditLoaded] = useState(false)
  const [retry, setRetry] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    fetchClients(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) {
          setClients(data)
          setClientsError(null)
        }
      })
      .catch((error) => {
        if (!controller.signal.aborted) setClientsError(String(error))
      })
      .finally(() => {
        if (!controller.signal.aborted) setClientsLoaded(true)
      })
    return () => controller.abort()
  }, [retry])
  const pendingAudit = useRef<ReturnType<typeof setTimeout> | null>(null)
  const auditRequest = useRef<AbortController | null>(null)
  const latestEvent = events[0]
  useEffect(() => {
    // Throttle rather than debounce so sustained traffic never starves audit updates.
    if (pendingAudit.current !== null) return
    pendingAudit.current = setTimeout(
      () => {
        pendingAudit.current = null
        auditRequest.current?.abort()
        const controller = new AbortController()
        auditRequest.current = controller
        fetchAuditLog(20, controller.signal)
          .then((data) => {
            if (!controller.signal.aborted) {
              setAudit(data)
              setAuditError(null)
            }
          })
          .catch((error) => {
            if (!controller.signal.aborted) setAuditError(String(error))
          })
          .finally(() => {
            if (!controller.signal.aborted) setAuditLoaded(true)
          })
      },
      latestEvent ? 1000 : 0,
    )
  }, [latestEvent, retry])
  useEffect(
    () => () => {
      if (pendingAudit.current !== null) clearTimeout(pendingAudit.current)
      pendingAudit.current = null
      auditRequest.current?.abort()
    },
    [],
  )
  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div className="flex items-center justify-between">
        <h1 className="text-lg font-semibold">Admin Dashboard</h1>
        <div role="status" className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span className={`h-2 w-2 rounded-full ${connected ? 'bg-emerald-500' : 'bg-red-500'}`} />
          {connectionError ?? (connected ? 'Live events connected' : 'Disconnected — retrying…')}
        </div>
      </div>

      {(clientsError || auditError) && (
        <button onClick={() => setRetry((value) => value + 1)} className="text-sm underline">
          Retry failed panels
        </button>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">
            Live events <span className="text-slate-500 dark:text-slate-400">({events.length})</span>
          </h2>
          <p className="mb-3 text-xs text-slate-500 dark:text-slate-400">
            Do a login/refresh/reuse in Acme Notes (localhost:5174) — you'll see it here instantly.
          </p>
          <ul className="max-h-96 space-y-2 overflow-y-auto">
            {events.length === 0 && (
              <li className="text-sm text-slate-500 dark:text-slate-400">Waiting for the first event…</li>
            )}
            {events.map((e, i) => (
              <li
                key={`${e.type}-${e.at}-${i}`}
                className="flex items-start justify-between gap-3 border-b border-slate-100 pb-2 text-sm dark:border-slate-800"
              >
                <div>
                  <EventBadge type={e.type} />
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{describeEvent(e)}</p>
                </div>
                <span className="shrink-0 text-xs text-slate-500 dark:text-slate-400">
                  {new Date(e.at).toLocaleTimeString('en-US')}
                </span>
              </li>
            ))}
          </ul>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Registered clients</h2>
          {clientsError && <p role="alert">Clients: {clientsError}</p>}
          {!clientsLoaded && <p role="status">Loading clients…</p>}
          {clientsLoaded && !clientsError && clients.length === 0 && <p>No registered clients.</p>}
          <div className="space-y-3">
            {clients.map((c) => (
              <div key={c.clientId} className="rounded-lg border border-slate-100 p-3 text-sm dark:border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="font-medium">{c.name}</span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs ${
                      c.confidential
                        ? 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                        : 'bg-blue-100 text-blue-700 dark:bg-blue-950 dark:text-blue-300'
                    }`}
                  >
                    {c.confidential ? 'confidential' : 'public + PKCE'}
                  </span>
                </div>
                <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">{c.clientId}</p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  grant types: {c.allowedGrantTypes.join(', ')}
                </p>
              </div>
            ))}
          </div>
        </section>
      </div>

      <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Audit log</h2>
        {auditError && <p role="alert">Audit log: {auditError}</p>}
        {!auditLoaded && <p role="status">Loading audit log…</p>}
        {auditLoaded && !auditError && audit.length === 0 && <p>No audit events yet.</p>}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="text-xs text-slate-500 dark:text-slate-400">
                <th className="pb-2 pr-4">Event</th>
                <th className="pb-2 pr-4">Client</th>
                <th className="pb-2 pr-4">Metadata</th>
                <th className="pb-2">When</th>
              </tr>
            </thead>
            <tbody>
              {audit.map((entry, i) => (
                <tr
                  key={`${entry.eventType}-${entry.occurredAt}-${i}`}
                  className="border-t border-slate-100 dark:border-slate-800"
                >
                  <td className="py-2 pr-4">
                    <EventBadge type={entry.eventType} />
                  </td>
                  <td className="py-2 pr-4 font-mono text-xs">{entry.clientId ?? '—'}</td>
                  <td className="py-2 pr-4 font-mono text-xs text-slate-500 dark:text-slate-400">
                    {Object.keys(entry.metadata ?? {}).length === 0 ? '—' : JSON.stringify(entry.metadata)}
                  </td>
                  <td className="py-2 text-xs text-slate-500 dark:text-slate-400">
                    {new Date(entry.occurredAt).toLocaleString('en-US')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
