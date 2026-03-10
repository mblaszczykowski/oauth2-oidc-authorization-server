import { useState } from 'react'
import { signIn } from '../lib/auth'
import { AUTH_SERVER, CLIENT_CONFIG } from '../lib/config'

/**
 * The console has no password field of its own and never sees one: it hands the operator
 * to /authorize and gets back a token, exactly like any other client of this server.
 */
export function LoginPage({ returnTo }: { returnTo: string }) {
  const [error, setError] = useState<string | null>(null)

  const handleSignIn = () => {
    setError(null)
    signIn(returnTo).catch((e: unknown) => {
      // crypto.subtle is undefined outside a secure context — it works on localhost, but
      // opening the console over plain HTTP from a LAN address would otherwise make this
      // button a silent no-op.
      setError(`Could not start the login: ${String(e)}`)
    })
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-8 p-6">
      <div className="flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-600 text-lg font-bold text-white">
          M
        </div>
        <span className="text-xl font-semibold">MyAuth Console</span>
      </div>

      <div className="w-full max-w-sm rounded-2xl border border-slate-200 bg-white p-8 text-center shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h1 className="mb-2 text-lg font-semibold">Admin sign-in</h1>
        <p className="mb-6 text-sm text-slate-500 dark:text-slate-400">
          The console authenticates through the server it administers — Authorization Code
          Flow + PKCE as a <strong>public client</strong>, then <code>/admin/**</code> checks
          the <code>admin</code> scope and the ADMIN role on the token's subject.
        </p>
        <button
          onClick={handleSignIn}
          className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-slate-700 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-200"
        >
          Sign in with MyAuth
        </button>
        {error && <p className="mt-4 text-sm text-red-600 dark:text-red-400">{error}</p>}
        <p className="mt-6 text-xs text-slate-500 dark:text-slate-400">
          client_id <code>{CLIENT_CONFIG.clientId}</code> · scope <code>{CLIENT_CONFIG.scope}</code>
        </p>
      </div>

      <a
        href={`${AUTH_SERVER}/.well-known/openid-configuration`}
        target="_blank"
        rel="noreferrer"
        className="text-xs text-slate-500 underline underline-offset-2 hover:text-slate-600 dark:text-slate-400 dark:hover:text-slate-300"
      >
        view the server's discovery document →
      </a>
    </div>
  )
}
