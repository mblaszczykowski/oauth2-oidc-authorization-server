import { endSession, getAccessToken, renewAccessToken } from './auth'
import { AUTH_SERVER } from './config'

/** Distinguishable from a transport failure so callers can say "sign in again" instead of
 *  rendering a raw status code the operator can do nothing about. */
export class SessionExpiredError extends Error {
  constructor() {
    super('Your admin session has ended — sign in again.')
  }
}

function bearer(token: string): HeadersInit {
  return { Authorization: `Bearer ${token}` }
}

/**
 * /admin/** takes a real access token carrying the `admin` scope, issued to a user who
 * holds the ADMIN role — the console logs in through the very server it administers.
 *
 * The 401 path is the interesting one: the pre-flight expiry check in getAccessToken()
 * only knows what `expires_in` promised, so a token can still be dead early (revoked, or
 * signed by a key that has since been retired). One forced refresh separates "expired"
 * from "not allowed"; if the retry is refused too, the session is genuinely over and we
 * tear it down instead of leaving the dashboard silently failing on every panel.
 */
async function adminFetch(path: string): Promise<Response> {
  const token = await getAccessToken()
  if (!token) throw new SessionExpiredError()

  const res = await fetch(`${AUTH_SERVER}${path}`, { headers: bearer(token) })
  if (res.status !== 401) return res

  const renewed = await renewAccessToken()
  if (!renewed) throw new SessionExpiredError()

  const retry = await fetch(`${AUTH_SERVER}${path}`, { headers: bearer(renewed) })
  if (retry.status === 401) {
    endSession()
    throw new SessionExpiredError()
  }
  return retry
}

async function getJson<T>(path: string): Promise<T> {
  const res = await adminFetch(path)
  if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`)
  return res.json()
}

/** EventSource cannot set an Authorization header, so this one endpoint also accepts the
 *  token as a query parameter. Scoped to /admin/events alone — a token in a URL ends up in
 *  logs and Referer headers, which is exactly why it isn't the default anywhere else. */
export function adminEventsUrl(accessToken: string): string {
  return `${AUTH_SERVER}/admin/events?access_token=${encodeURIComponent(accessToken)}`
}

export interface ClientView {
  clientId: string
  name: string
  confidential: boolean
  redirectUris: string[]
  allowedGrantTypes: string[]
  allowedScopes: string[]
  createdAt: string
}

export interface AuditEventEntry {
  eventType: string
  clientId: string | null
  userId: string | null
  metadata: Record<string, unknown>
  occurredAt: string
}

export function fetchClients(): Promise<ClientView[]> {
  return getJson('/admin/clients')
}

export function fetchAuditLog(limit = 50): Promise<AuditEventEntry[]> {
  return getJson(`/admin/audit?limit=${limit}`)
}

export interface SigningKeyView {
  kid: string
  algorithm: string
  status: 'ACTIVE' | 'RETIRING' | 'RETIRED'
  activeFrom: string
  activeUntil: string | null
  createdAt: string
  usableForSigning: boolean
  usableForVerification: boolean
}

export function fetchSigningKeys(): Promise<SigningKeyView[]> {
  return getJson('/admin/signing-keys')
}
