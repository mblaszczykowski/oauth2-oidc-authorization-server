export interface DecodedJwt {
  header: Record<string, unknown>
  payload: Record<string, unknown>
  signatureB64: string
}

function base64UrlDecode(segment: string): string {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(segment.length / 4) * 4, '=')
  return decodeURIComponent(
    atob(padded)
      .split('')
      .map((c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0'))
      .join(''),
  )
}

/**
 * JSON.parse zwraca `any`, więc przypisanie go do Record<string, unknown> było
 * NIESPRAWDZONYM rzutowaniem. `JSON.parse("null")` zwraca null i przechodzi przez try/catch
 * bez szwanku — a Object.entries(null) rzuca TypeError. Token `bnVsbA.bnVsbA.sig` (trzy części,
 * poprawny base64url, poprawny JSON) wywracał całą konsolę na biały ekran, bo nigdzie nie ma
 * error boundary. Zawężamy typ zamiast go deklarować.
 */
function parseObject(segment: string): Record<string, unknown> | null {
  const value: unknown = JSON.parse(base64UrlDecode(segment))
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

export function decodeJwt(token: string): DecodedJwt | null {
  const parts = token.trim().split('.')
  if (parts.length !== 3) return null
  try {
    const header = parseObject(parts[0])
    const payload = parseObject(parts[1])
    if (!header || !payload) return null
    return { header, payload, signatureB64: parts[2] }
  } catch {
    return null
  }
}
