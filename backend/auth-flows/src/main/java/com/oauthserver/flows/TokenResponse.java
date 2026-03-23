package com.oauthserver.flows;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Result of a flow — no id_token field: deliberate, since issuing an OAuth token response
 * doesn't need to know whether OIDC scope was requested. auth-web calls {@code IdTokenService}
 * separately and adds id_token to the final JSON response when scope contains "openid".
 */
public record TokenResponse(
        String accessToken,
        long expiresInSeconds,
        String refreshToken,
        Set<String> scope,
        UUID userId,
        String clientId,
        String nonce,
        /** {@code null} for client_credentials (no end user). */
        Instant authTime
) {
}
