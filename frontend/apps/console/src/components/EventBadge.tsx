const STYLES: Record<string, string> = {
  TOKEN_ISSUED: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300',
  TOKEN_REVOKED: 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300',
  REUSE_DETECTED: 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-300',
  LOGIN_FAILED: 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300',
  LOGIN_SUCCEEDED: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300',
  CONSENT_GRANTED: 'bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300',
  KEY_ROTATED: 'bg-purple-100 text-purple-700 dark:bg-purple-950 dark:text-purple-300',
  KEY_RETIRED: 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
}

const LABELS: Record<string, string> = {
  TOKEN_ISSUED: 'Token issued',
  TOKEN_REVOKED: 'Token revoked',
  REUSE_DETECTED: 'Reuse detected',
  LOGIN_FAILED: 'Login failed',
  LOGIN_SUCCEEDED: 'Login succeeded',
  CONSENT_GRANTED: 'Consent granted',
  KEY_ROTATED: 'Key rotated',
  KEY_RETIRED: 'Key retired',
}

export function EventBadge({ type }: { type: string }) {
  const style = STYLES[type] ?? 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
  return <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${style}`}>{LABELS[type] ?? type}</span>
}
