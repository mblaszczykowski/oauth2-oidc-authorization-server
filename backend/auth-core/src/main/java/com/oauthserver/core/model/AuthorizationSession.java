package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Stan pomiędzy {@code GET /authorize} -> {@code /login} -> {@code /consent}. Żyje wyłącznie
 * w Valkey (TTL, patrz plan.md §3) — celowo nie ma odpowiednika w Postgresie, bo to dane
 * krótkożyciowe i nigdy nie muszą przetrwać restartu procesu tak jak refresh tokeny.
 */
public record AuthorizationSession(
        String id,
        String clientId,
        String redirectUri,
        Set<String> requestedScope,
        String state,
        String codeChallenge,
        CodeChallengeMethod codeChallengeMethod,
        String nonce,
        UUID userId,
        Instant createdAt,
        Instant expiresAt
) {

    public AuthorizationSession {
        requestedScope = Set.copyOf(requestedScope);
    }

    public boolean isExpired(Instant now) {
        return now.isAfter(expiresAt);
    }

    public boolean isAuthenticated() {
        return userId != null;
    }

    public AuthorizationSession withAuthenticatedUser(UUID authenticatedUserId) {
        return new AuthorizationSession(id, clientId, redirectUri, requestedScope, state,
                codeChallenge, codeChallengeMethod, nonce, authenticatedUserId, createdAt, expiresAt);
    }
}
