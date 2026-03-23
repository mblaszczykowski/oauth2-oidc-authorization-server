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
  RETIRING: 'Does NOT sign, but still in the JWKS — old tokens still verify',
  RETIRED: 'Removed from the JWKS — tokens signed with it no longer verify',
}

/**
 * Key rotation visualizer. Zero-downtime rotation is the most interesting mechanic in
 * this project, and until now the only way to see it was to look directly at the
 * database table.
 *
 * The key thing to show: the OVERLAP window. Between a rotation and the old key's
 * retirement from the JWKS, there are TWO keys — the new one signs, the old one no
 * longer signs but still verifies. That's why rotation never invalidates anyone's
 * tokens.
 */
export function KeysPage() {
  const [keys, setKeys] = useState<SigningKeyView[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const now = useTickingClock(1000)

  useEffect(() => {
    fetchSigningKeys()
      .then(setKeys)
      .catch((e: unknown) => setError(String(e)))
  }, [])

  const active = keys?.filter((k) => k.status === 'ACTIVE') ?? []

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6">
      <div>
        <h1 className="text-lg font-semibold">Signing Keys</h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Lifecycle: <code>ACTIVE → RETIRING → RETIRED</code>. During the overlap window, two
          keys are present in the JWKS at once — that's why rotation never invalidates a
          previously issued token.
        </p>
      </div>

      {error && <p className="text-sm text-red-600 dark:text-red-400">{error}</p>}

      {keys && active.length !== 1 && (
        <p className="rounded-lg bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">
          ⚠ Expected exactly one ACTIVE key, found {active.length}. This invariant is
          enforced by a partial unique index (migration V2) — this value should never
          drift from 1.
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
                    <dt>Leaves the JWKS</dt>
                    <dd>
                      {retiresIn > 0
                        ? `in ${Math.floor(retiresIn / 3_600_000)}h ${Math.floor((retiresIn % 3_600_000) / 60_000)}m`
                        : 'at the next retirement run'}
                    </dd>
                  </>
                )}
              </dl>
            </li>
          )
        })}
      </ol>

      {keys?.length === 0 && (
        <p className="text-sm text-slate-500 dark:text-slate-400">No keys yet — the server generates the first one at startup.</p>
      )}
    </div>
  )
}
