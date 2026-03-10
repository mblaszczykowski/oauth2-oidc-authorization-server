import { useOAuthCallback } from '@oauth-server/shared/useOAuthCallback'
import { CLIENT_CONFIG } from '../lib/oauth'
import { storage } from '../lib/storage'

export function CallbackPage() {
  const error = useOAuthCallback({
    config: CLIENT_CONFIG,
    storage,
    // replace(), not href=: href PUSHES a history entry, so /callback?code=... stuck
    // around as the previous entry. Going back would re-attempt the single-use code
    // exchange (invalid_grant) or hang the page on "Finishing login…" when restored
    // from bfcache.
    onSuccess: () => window.location.replace('/'),
  })

  if (error) {
    return (
      <div className="flex min-h-screen items-center justify-center p-6">
        <div className="max-w-md rounded-xl border border-red-200 bg-red-50 p-6 text-red-800 dark:border-red-900 dark:bg-red-950 dark:text-red-200">
          <h1 className="mb-2 font-semibold">Login failed</h1>
          <p className="text-sm">{error}</p>
          <a href="/" className="mt-4 inline-block text-sm underline underline-offset-2">
            ← Back to Acme Notes
          </a>
        </div>
      </div>
    )
  }

  return (
    <div className="flex min-h-screen items-center justify-center">
      <p className="animate-pulse text-slate-500 dark:text-slate-400">Finishing login…</p>
    </div>
  )
}
