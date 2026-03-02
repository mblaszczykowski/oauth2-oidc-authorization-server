package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Reprezentacja authorization code w bazie. {@code codeHash} = SHA-256(rawCode) — surowa
 * wartość kodu nigdy nie trafia do bazy, dokładnie jak hasło (plan.md §6.3). {@code used}
 * jest ustawiane atomowo przez repozytorium przy wymianie na token (UPDATE ... RETURNING).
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
        /** Przepisany z sesji autoryzacji — patrz OIDC Core §2 (auth_time). */
        Instant authTime,
        boolean used,
        Instant expiresAt,
        Instant createdAt
) {

    public AuthorizationCode {
        scope = Set.copyOf(scope);
    }

    public boolean isExpired(Instant now) {
        return now.isAfter(expiresAt);
    }
}
