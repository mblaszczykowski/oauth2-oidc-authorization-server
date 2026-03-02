package com.oauthserver.flows;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Wynik flow — bez pola id_token: to celowe (plan.md §2 diagram modułów), OIDC nie jest
 * zależnością auth-flows. Warstwa web (auth-web), która zna zarówno auth-flows jak i
 * auth-oidc, dokłada id_token do finalnej odpowiedzi JSON gdy scope zawiera "openid".
 */
public record TokenResponse(
        String accessToken,
        long expiresInSeconds,
        String refreshToken,
        Set<String> scope,
        UUID userId,
        String clientId,
        String nonce,
        /** {@code null} dla client_credentials (brak end-usera). */
        Instant authTime
) {
}
