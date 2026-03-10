package com.oauthserver.jwt;

/**
 * A DPoP proof (RFC 9449) that has already been validated.
 *
 * @param keyThumbprint RFC 7638 SHA-256 thumbprint of the public key the client proved it holds.
 *                      This is the value that goes into the access token's {@code cnf.jkt} claim
 *                      and that a later request has to reproduce.
 * @param jwtId         the proof's {@code jti}, kept so the caller can record it against replay
 */
public record DPoPProof(String keyThumbprint, String jwtId) {
}
