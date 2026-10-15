import { useEffect, useState } from 'react'
import { useTickingClock } from '@oauth-server/shared/useTickingClock'
import { fetchSigningKeys, type SigningKeyView } from '../lib/api'
const STATUS_STYLE: Record<string, string> = {
  ACTIVE: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300',
  RETIRING: 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300',
  RETIRED: 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400',
}
const STATUS_MEANING: Record<string, string> = {
  ACTIVE: 'Signs new tokens and is present in the JWKS',
  RETIRING: 'Does not sign new tokens; verifies existing tokens until the configured cutoff',
  RETIRED: 'Removed from the JWKS — tokens signed with it no longer verify',
}
export function KeysPage() {
  const [keys, setKeys] = useState<SigningKeyView[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const now = useTickingClock(1000)
  const [retry, setRetry] = useState(0)
  useEffect(() => {
    let controller: AbortController | null = null
    const load = () => {
      controller?.abort()
      const request = new AbortController()
      controller = request
      fetchSigningKeys(request.signal)
        .then((data) => {
          if (!request.signal.aborted) {
            setKeys(data)
            setError(null)
          }
        })
        .catch((error) => {
          if (!request.signal.aborted) setError(String(error))
        })
    }
    load()
    const timer = setInterval(load, 15000)
    window.addEventListener('focus', load)
    return () => {
      controller?.abort()
      clearInterval(timer)
      window.removeEventListener('focus', load)
    }
  }, [retry])
  const active = keys?.filter((k) => k.status === 'ACTIVE') ?? []
  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6">
      <div>
        <h1 className="text-lg font-semibold">Signing Keys</h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Lifecycle: <code>ACTIVE → RETIRING → RETIRED</code>. During the overlap window, two keys are present in the
          JWKS at once. The previous key can verify existing tokens until its configured cutoff.
        </p>
      </div>

      {error && (
        <p role="alert">
          {error}{' '}
          <button className="underline" onClick={() => setRetry((value) => value + 1)}>
            Retry
          </button>
        </p>
      )}
      {!keys && !error && <p role="status">Loading signing keys…</p>}

      {keys && active.length !== 1 && (
        <p className="rounded-lg bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">
          ⚠ Expected exactly one ACTIVE key, found {active.length}. The server should have one key available for
          signing. Investigate its key lifecycle if this persists.
        </p>
      )}

      <ol className="space-y-3">
        {keys?.map((key) => {
          const retiresIn = key.activeUntil ? new Date(key.activeUntil).getTime() - now : null
          return (
            <li
              key={key.kid}
              className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <code className="font-mono text-sm">{key.kid}</code>
                <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLE[key.status]}`}>
                  {key.status}
                </span>
              </div>
              <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{STATUS_MEANING[key.status]}</p>
              <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                <dt>Algorithm</dt>
                <dd className="font-mono">{key.algorithm}</dd>
                <dt>Active since</dt>
                <dd>{new Date(key.activeFrom).toLocaleString('en-US')}</dd>
                {retiresIn !== null && (
                  <>
                    <dt>Verification cutoff</dt>
                    <dd>
                      {key.status === 'RETIRED'
                        ? 'Retired'
                        : retiresIn > 0
                          ? `in ${Math.floor(retiresIn / 3600000)}h ${Math.floor((retiresIn % 3600000) / 60000)}m`
                          : 'Cutoff reached; status cleanup pending'}
                    </dd>
                  </>
                )}
              </dl>
            </li>
          )
        })}
      </ol>

      {keys?.length === 0 && (
        <p className="text-sm text-slate-500 dark:text-slate-400">
          No keys yet — the server generates the first one at startup.
        </p>
      )}
    </div>
  )
}
