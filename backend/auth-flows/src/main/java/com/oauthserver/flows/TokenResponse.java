package com.oauthserver.flows;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Result of a flow — no id_token field: deliberate, since OIDC is not a dependency of
 * auth-flows. The web layer (auth-web), which knows about both auth-flows and auth-oidc,
 * adds id_token to the final JSON response when scope contains "openid".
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
