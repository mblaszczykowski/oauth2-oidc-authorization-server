package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * State between {@code GET /authorize} -> {@code /login} -> {@code /consent}. Lives entirely
 * in Valkey (TTL-bound, short-lived state) — deliberately has no Postgres counterpart, since
 * this data is short-lived and never needs to survive a process restart the way refresh
 * tokens do.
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
        /** The moment the user actually authenticated — the source of the {@code auth_time}
         *  claim in the ID Token. {@code null} until the session is authenticated. */
        Instant authenticatedAt,
        Instant createdAt,
        Instant expiresAt
) {

    public AuthorizationSession {
        requestedScope = Set.copyOf(requestedScope);
    }

    public boolean isAuthenticated() {
        return userId != null;
    }

    public AuthorizationSession withAuthenticatedUser(UUID authenticatedUserId, Instant authenticatedAt) {
        return new AuthorizationSession(id, clientId, redirectUri, requestedScope, state,
                codeChallenge, codeChallengeMethod, nonce, authenticatedUserId, authenticatedAt,
                createdAt, expiresAt);
    }
}
