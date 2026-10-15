import { endSession, getAccessToken, renewAccessToken } from './auth'
import { AUTH_SERVER } from './config'
export class SessionExpiredError extends Error {
  constructor() {
    super('Your admin session has ended — sign in again.')
  }
}
function bearer(token: string): HeadersInit {
  return { Authorization: `Bearer ${token}` }
}
export async function adminFetch(path: string, signal?: AbortSignal): Promise<Response> {
  const token = await getAccessToken()
  if (!token) throw new SessionExpiredError()
  const res = await fetch(`${AUTH_SERVER}${path}`, {
    headers: bearer(token),
    signal: signal ?? AbortSignal.timeout(15000),
  })
  if (res.status !== 401) return res
  const latest = await getAccessToken()
  const renewed = latest && latest !== token ? latest : await renewAccessToken()
  if (!renewed) throw new SessionExpiredError()
  const retry = await fetch(`${AUTH_SERVER}${path}`, {
    headers: bearer(renewed),
    signal: signal ?? AbortSignal.timeout(15000),
  })
  if (retry.status === 401) {
    endSession()
    throw new SessionExpiredError()
  }
  return retry
}
async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await adminFetch(path, signal)
  if (res.status === 403) throw new Error('Access denied. Your account needs the admin scope and ADMIN role.')
  if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`)
  return res.json()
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
export function fetchClients(signal?: AbortSignal): Promise<ClientView[]> {
  return getJson('/admin/clients', signal)
}
export function fetchAuditLog(limit = 50, signal?: AbortSignal): Promise<AuditEventEntry[]> {
  return getJson(`/admin/audit?limit=${limit}`, signal)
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
export function fetchSigningKeys(signal?: AbortSignal): Promise<SigningKeyView[]> {
  return getJson('/admin/signing-keys', signal)
}
