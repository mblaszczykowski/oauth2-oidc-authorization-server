export const AUTH_SERVER = import.meta.env.VITE_AUTH_SERVER ?? 'http://localhost:8080'

/** /admin/** wymaga teraz klucza API. Konsola to narzędzie operatora uruchamiane lokalnie,
 *  więc klucz podaje się przez zmienną środowiskową Vite — nie jest to sekret współdzielony
 *  z użytkownikami końcowymi. */
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY ?? ''

const adminHeaders: HeadersInit = { 'X-Admin-Api-Key': ADMIN_API_KEY }

/** EventSource nie potrafi wysłać własnych nagłówków, więc strumień SSE przyjmuje klucz
 *  w query stringu. Akceptowalne dla narzędzia operatora na localhoście; w produkcji
 *  właściwą odpowiedzią jest cookie sesji admina. */
export const ADMIN_EVENTS_URL =
  `${AUTH_SERVER}/admin/events?api_key=${encodeURIComponent(ADMIN_API_KEY)}`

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
  const res = await fetch(`${AUTH_SERVER}/admin/clients`, { headers: adminHeaders })
  if (!res.ok) throw new Error(`GET /admin/clients -> ${res.status}`)
  return res.json()
}

export async function fetchAuditLog(limit = 50): Promise<AuditEventEntry[]> {
  const res = await fetch(`${AUTH_SERVER}/admin/audit?limit=${limit}`, { headers: adminHeaders })
  if (!res.ok) throw new Error(`GET /admin/audit -> ${res.status}`)
  return res.json()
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

export async function fetchSigningKeys(): Promise<SigningKeyView[]> {
  const res = await fetch(`${AUTH_SERVER}/admin/signing-keys`, { headers: adminHeaders })
  if (!res.ok) throw new Error(`GET /admin/signing-keys -> ${res.status}`)
  return res.json()
}

