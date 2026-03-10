package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Representation of an authorization code in the database. {@code codeHash} = SHA-256(rawCode)
 * — the raw code value never reaches the database, exactly like a password (ADR-0005).
 * {@code used} is set atomically by the repository when exchanging for a token
 * (UPDATE ... RETURNING).
 */
public record AuthorizationCode(
        UUID id,
        String codeHash,
        String clientId,
        UUID userId,
        String redirectUri,
        Set<String> scope,
        String codeChallenge,
        CodeChallengeMethod codeChallengeMethod,
        String nonce,
        /** Copied from the authorization session — see OIDC Core §2 (auth_time). */
        Instant authTime,
        boolean used,
        Instant expiresAt,
        Instant createdAt
) {

    public AuthorizationCode {
        scope = Set.copyOf(scope);
    }
}
