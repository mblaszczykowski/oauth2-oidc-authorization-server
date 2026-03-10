export { decodeJwt } from '@oauth-server/shared/jwt'
export type { DecodedJwt } from '@oauth-server/shared/jwt'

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
