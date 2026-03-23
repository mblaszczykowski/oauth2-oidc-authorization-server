import { useState } from 'react'
import { useTickingClock } from '@oauth-server/shared/useTickingClock'
import { CLAIM_DESCRIPTIONS, decodeJwt } from '../lib/jwt'

export function InspectorPage() {
  const [input, setInput] = useState('')
  const decoded = input.trim() ? decodeJwt(input) : null
  const isInvalid = input.trim().length > 0 && decoded === null

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6">
      <div>
        <h1 className="text-lg font-semibold">JWT Inspector</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Paste any access_token / id_token issued by this server (or copied from Acme Notes).
        </p>
      </div>

      <label htmlFor="jwt-input" className="sr-only">
        JWT to decode
      </label>
      <textarea
        id="jwt-input"
        value={input}
        onChange={(e) => setInput(e.target.value)}
        placeholder="eyJhbGciOiJSUzI1NiIs..."
        rows={4}
        className="w-full rounded-xl border border-slate-200 bg-white p-3 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:border-slate-800 dark:bg-slate-900"
      />

      {isInvalid && <p className="text-sm text-red-600 dark:text-red-400">This doesn't look like a valid JWT (expected 3 dot-separated parts).</p>}

      {decoded && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <ClaimsCard title="HEADER" color="rose" claims={decoded.header} />
          <ClaimsCard title="PAYLOAD" color="violet" claims={decoded.payload} />
          <div className="rounded-2xl border-2 border-sky-200 bg-sky-50 p-4 dark:border-sky-900 dark:bg-sky-950">
            <h2 className="mb-3 text-xs font-bold tracking-wide text-sky-700 dark:text-sky-300">SIGNATURE</h2>
            <p className="mb-2 text-xs text-sky-800 dark:text-sky-300">
              Verified using the public key from <code>/.well-known/jwks.json</code> matching the{' '}
              <code>kid</code> in the header. This inspector doesn't verify the signature — it only
              displays its raw content (that would require the private/public key; the inspector
              runs purely client-side).
            </p>
            <code className="block break-all rounded-lg bg-white/60 p-2 text-[10px] dark:bg-black/20">
              {decoded.signatureB64}
            </code>
          </div>
        </div>
      )}

      {decoded && <TimestampSummary payload={decoded.payload} />}
    </div>
  )
}

function ClaimsCard({ title, color, claims }: { title: string; color: 'rose' | 'violet'; claims: Record<string, unknown> }) {
  const colorClasses =
    color === 'rose'
      ? 'border-rose-200 bg-rose-50 dark:border-rose-900 dark:bg-rose-950 text-rose-700 dark:text-rose-300'
      : 'border-violet-200 bg-violet-50 dark:border-violet-900 dark:bg-violet-950 text-violet-700 dark:text-violet-300'

  return (
    <div className={`rounded-2xl border-2 p-4 ${colorClasses}`}>
      <h2 className="mb-3 text-xs font-bold tracking-wide">{title}</h2>
      <dl className="space-y-2">
        {Object.entries(claims).map(([key, value]) => (
          <div key={key} className="group relative">
            <dt className="font-mono text-xs font-semibold">{key}</dt>
            <dd className="break-all font-mono text-xs opacity-80">{JSON.stringify(value)}</dd>
            {CLAIM_DESCRIPTIONS[key] && (
              <p className="mt-0.5 text-[10px] italic opacity-60">{CLAIM_DESCRIPTIONS[key]}</p>
            )}
          </div>
        ))}
      </dl>
    </div>
  )
}

function TimestampSummary({ payload }: { payload: Record<string, unknown> }) {
  // Hook BEFORE the early return — rules-of-hooks: call order must stay identical across
  // every render, and `exp === null` depends on the pasted token.
  const now = useTickingClock(1000) / 1000

  const exp = typeof payload.exp === 'number' ? payload.exp : null
  const iat = typeof payload.iat === 'number' ? payload.iat : null
  if (exp === null) return null

  const expired = exp < now
  const lifetimeSec = iat !== null ? exp - iat : null

  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-4 text-sm dark:border-slate-800 dark:bg-slate-900">
      <p>
        Issued: {iat !== null ? new Date(iat * 1000).toLocaleString('en-US') : '—'}
        {lifetimeSec !== null && <span className="text-slate-500 dark:text-slate-400"> (lifetime {lifetimeSec}s)</span>}
      </p>
      <p className={expired ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}>
        {expired ? '⚠ Token expired' : '✓ Token still valid'}: {new Date(exp * 1000).toLocaleString('en-US')}
      </p>
    </div>
  )
}
