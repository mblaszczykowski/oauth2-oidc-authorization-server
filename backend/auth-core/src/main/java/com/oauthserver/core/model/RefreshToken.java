package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Opaque refresh token (świadomie NIE JWT — patrz ADR-0002). {@code familyId} spina cały
 * łańcuch rotacji: to jest klucz do reuse detection (plan.md §6.4) — jeśli ktoś użyje tokena,
 * który ma już następcę (czyli {@code revoked=true} z powodu {@link RevocationReason#ROTATED}),
 * unieważniana jest cała rodzina, nie tylko ten token.
 */
public record RefreshToken(
        UUID id,
        String tokenHash,
        UUID familyId,
        UUID parentTokenId,
        String clientId,
        UUID userId,
        Set<String> scope,
        Instant issuedAt,
        /** Moment wydania PIERWSZEGO tokena w rodzinie — kopiowany przy każdej rotacji (świadoma
         *  denormalizacja), żeby egzekwować absolutny limit 30 dni bez dodatkowego zapytania. */
        Instant familyIssuedAt,
        Instant expiresAt,
        /** Moment PIERWOTNEGO uwierzytelnienia — kopiowany przy każdej rotacji, żeby ID Token
         *  wydany przy odświeżeniu niósł prawdziwy auth_time (OIDC Core §12.2), a nie chwilę
         *  wydania. Bez tego RP egzekwujący max_age dało się trzymać "świeżo zalogowanym"
         *  w nieskończoność. */
        Instant authTime,
        boolean revoked,
        RevocationReason revokedReason
) {

    public RefreshToken {
        scope = Set.copyOf(scope);
    }

    public boolean isExpired(Instant now) {
        return now.isAfter(expiresAt);
    }

    public boolean isUsable(Instant now) {
        return !revoked && !isExpired(now);
    }
}
