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
 * JSON.parse returns `any`, so assigning it to Record<string, unknown> was an UNCHECKED
 * cast. `JSON.parse("null")` returns null and sails through the try/catch unharmed — and
 * Object.entries(null) throws a TypeError. The token `bnVsbA.bnVsbA.sig` (three parts,
 * valid base64url, valid JSON) crashed the whole console to a white screen, since there's
 * no error boundary anywhere. We narrow the type instead of just declaring it.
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
  iss: 'Issuer — who signed this token.',
  sub: "Subject — the identifier of the token's principal (user_id or client_id).",
  aud: 'Audience — who the token is intended for (usually the client_id).',
  exp: 'Expiration — Unix timestamp after which the token is no longer valid.',
  iat: 'Issued At — Unix timestamp when the token was issued.',
  jti: 'JWT ID — a unique token identifier (used for revocation/blacklisting).',
  nonce: 'Value from /authorize — protects the ID Token against replay attacks.',
  scope: 'The permission scope granted to this token.',
  client_id: 'The client the token was issued to.',
  auth_time: 'The moment the user actually authenticated.',
  email_verified: 'Whether the email address has been verified.',
  preferred_username: 'The display username.',
  kid: 'Key ID — which key from the JWKS verifies this signature.',
  alg: 'Signing algorithm (RS256 = RSA+SHA256, ES256 = ECDSA+SHA256).',
  typ: 'Token type (always "JWT").',
}
