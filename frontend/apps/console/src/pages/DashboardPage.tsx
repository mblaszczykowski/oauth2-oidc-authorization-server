import { useEffect, useState } from 'react'
import { fetchAuditLog, fetchClients, type AuditEventEntry, type ClientView } from '../lib/api'
import { useLiveEvents, type LiveEvent } from '../lib/useLiveEvents'
import { EventBadge } from '../components/EventBadge'

/** Każdy typ zdarzenia niesie inny zestaw pól — patrz EventSerializer po stronie backendu. */
function describeEvent(e: LiveEvent): string {
  const parts: string[] = []
  if (typeof e.username === 'string') parts.push(e.username)
  if (typeof e.clientId === 'string') parts.push(e.clientId)
  if (typeof e.grantType === 'string') parts.push(`grant=${e.grantType}`)
  if (typeof e.newKid === 'string') parts.push(`kid=${e.newKid}`)
  if (typeof e.familyId === 'string') parts.push(`family=${e.familyId.slice(0, 8)}…`)
  return parts.join(' · ')
}

export function DashboardPage() {
  const { events, connected } = useLiveEvents()
  const [clients, setClients] = useState<ClientView[]>([])
  const [audit, setAudit] = useState<AuditEventEntry[]>([])
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    fetchClients().then(setClients).catch((e) => setError(String(e)))
    fetchAuditLog(20).then(setAudit).catch((e) => setError(String(e)))
  }, [])

  // Odśwież tabelę audytu, kiedy przyjdzie nowe zdarzenie na żywo (SseBroadcastListener
  // i AuditPersistenceListener to dwaj niezależni słuchacze tego samego eventu — ten drugi
  // mógł jeszcze nie zdążyć zapisać do bazy w momencie SSE, stąd małe opóźnienie odświeżenia).
  useEffect(() => {
    if (events.length === 0) return
    const timeout = setTimeout(() => fetchAuditLog(20).then(setAudit).catch(() => undefined), 300)
    return () => clearTimeout(timeout)
  }, [events.length])

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div className="flex items-center justify-between">
        <h1 className="text-lg font-semibold">Admin Dashboard</h1>
        <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span className={`h-2 w-2 rounded-full ${connected ? 'bg-emerald-500' : 'bg-red-500'}`} />
          {connected ? 'Połączono z /admin/events (SSE)' : 'Rozłączono — próbuję ponownie…'}
        </div>
      </div>

      {error && <p className="text-sm text-red-600 dark:text-red-400">{error}</p>}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">
            Zdarzenia na żywo <span className="text-slate-400">({events.length})</span>
          </h2>
          <p className="mb-3 text-xs text-slate-400">
            Wykonaj login/refresh/reuse w Acme Notes (localhost:5174) — zobaczysz to tutaj natychmiast.
          </p>
          <ul className="max-h-96 space-y-2 overflow-y-auto">
            {events.length === 0 && <li className="text-sm text-slate-400">Czekam na pierwsze zdarzenie…</li>}
            {events.map((e, i) => (
              <li key={`${e.type}-${e.at}-${i}`} className="flex items-start justify-between gap-3 border-b border-slate-100 pb-2 text-sm dark:border-slate-800">
                <div>
                  <EventBadge type={e.type} />
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    {/* LOGIN_* niosą username, KEY_ROTATED newKid — nie clientId, więc te trzy
                        typy zdarzeń renderowały wcześniej pusty wiersz. */}
                    {describeEvent(e)}
                  </p>
                </div>
                <span className="shrink-0 text-xs text-slate-400">{new Date(e.at).toLocaleTimeString('pl-PL')}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Zarejestrowani klienci</h2>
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
                <p className="mt-1 font-mono text-xs text-slate-400">{c.clientId}</p>
                <p className="mt-1 text-xs text-slate-400">grant types: {c.allowedGrantTypes.join(', ')}</p>
              </div>
            ))}
          </div>
        </section>
      </div>

      <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="mb-3 text-sm font-medium text-slate-500 dark:text-slate-400">Audyt (audit_events, trwały)</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="text-xs text-slate-400">
                <th className="pb-2 pr-4">Zdarzenie</th>
                <th className="pb-2 pr-4">Klient</th>
                <th className="pb-2 pr-4">Metadane</th>
                <th className="pb-2">Kiedy</th>
              </tr>
            </thead>
            <tbody>
              {audit.map((entry, i) => (
                <tr key={i} className="border-t border-slate-100 dark:border-slate-800">
                  <td className="py-2 pr-4"><EventBadge type={entry.eventType} /></td>
                  <td className="py-2 pr-4 font-mono text-xs">{entry.clientId ?? '—'}</td>
                  <td className="py-2 pr-4 font-mono text-xs text-slate-400">
                    {Object.keys(entry.metadata ?? {}).length === 0 ? '—' : JSON.stringify(entry.metadata)}
                  </td>
                  <td className="py-2 text-xs text-slate-400">{new Date(entry.occurredAt).toLocaleString('pl-PL')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
