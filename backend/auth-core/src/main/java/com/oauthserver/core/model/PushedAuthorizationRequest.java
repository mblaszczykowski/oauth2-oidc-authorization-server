package com.oauthserver.core.model;

import java.time.Instant;

/**
 * An authorization request the client pushed directly to the server (RFC 9126) instead of
 * encoding it into the browser's URL.
 * <p>
 * The parameters are kept as the raw wire strings rather than parsed into domain types on the
 * way in. The whole point of PAR is that {@code /authorize} then behaves EXACTLY as if the
 * client had sent these in the query string — same validation chain, same errors — so parsing
 * them earlier would mean two code paths that could disagree about what is valid.
 */
public record PushedAuthorizationRequest(
        String requestUri,
        String clientId,
        String redirectUri,
        String responseType,
        String scope,
        String state,
        String codeChallenge,
        String codeChallengeMethod,
        String nonce,
        Instant expiresAt
) {
}
