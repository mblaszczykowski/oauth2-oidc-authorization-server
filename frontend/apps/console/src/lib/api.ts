export const AUTH_SERVER = 'http://localhost:8080'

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

export async function fetchClients(): Promise<ClientView[]> {
  const res = await fetch(`${AUTH_SERVER}/admin/clients`)
  if (!res.ok) throw new Error(`GET /admin/clients -> ${res.status}`)
  return res.json()
}

export async function fetchAuditLog(limit = 50): Promise<AuditEventEntry[]> {
  const res = await fetch(`${AUTH_SERVER}/admin/audit?limit=${limit}`)
  if (!res.ok) throw new Error(`GET /admin/audit -> ${res.status}`)
  return res.json()
}

export async function fetchJwks(): Promise<{ keys: Array<Record<string, unknown>> }> {
  const res = await fetch(`${AUTH_SERVER}/.well-known/jwks.json`)
  if (!res.ok) throw new Error(`GET /.well-known/jwks.json -> ${res.status}`)
  return res.json()
}
