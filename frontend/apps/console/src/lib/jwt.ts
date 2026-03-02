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

export const CLAIM_DESCRIPTIONS: Record<string, string> = {
  iss: 'Wystawca (issuer) — kto podpisał token.',
  sub: 'Subject — identyfikator podmiotu tokena (user_id albo client_id).',
  aud: 'Audience — dla kogo token jest przeznaczony (zwykle client_id).',
  exp: 'Expiration — Unix timestamp, po którym token jest nieważny.',
  iat: 'Issued At — Unix timestamp wydania tokena.',
  jti: 'JWT ID — unikalny identyfikator tokena (używany do rewokacji/blacklisty).',
  nonce: 'Wartość z /authorize — chroni przed replay attack na ID Token.',
  scope: 'Zakres uprawnień przyznany temu tokenowi.',
  client_id: 'Klient, dla którego token został wydany.',
  auth_time: 'Moment faktycznego uwierzytelnienia użytkownika.',
  email_verified: 'Czy adres e-mail został zweryfikowany.',
  preferred_username: 'Nazwa użytkownika do wyświetlenia.',
  kid: 'Key ID — który klucz z JWKS zweryfikuje ten podpis.',
  alg: 'Algorytm podpisu (RS256 = RSA+SHA256, ES256 = ECDSA+SHA256).',
  typ: 'Typ tokena (zawsze "JWT").',
}
