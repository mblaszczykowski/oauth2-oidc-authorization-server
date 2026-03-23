package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Opaque refresh token (deliberately NOT a JWT). {@code familyId} ties
 * together the whole rotation chain: it's the key to reuse detection — if
 * someone uses a token that already has a successor (i.e. {@code revoked=true} because of
 * {@link RevocationReason#ROTATED}), the whole family is invalidated, not just that token.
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
        /** The moment the first token in the family was issued — copied on every rotation
         *  (a deliberate denormalization), so the absolute 30-day limit can be enforced
         *  without an extra query. */
        Instant familyIssuedAt,
        /** The moment of the original authentication — copied on every rotation, so the ID
         *  Token issued on refresh carries the real auth_time (OIDC Core §12.2), not the
         *  moment of issuance. Without this, an RP enforcing max_age could be kept
         *  "freshly logged in" indefinitely.
         *  <p>
         *  Declared before expiresAt to match the column order in refresh_tokens and every
         *  construction site: swapping the two here would swap auth_time and expires_at into
         *  each other's columns, which round-trips fine through the adapter on read (so the
         *  flows themselves keep working) while corrupting what retention and any operator
         *  query actually see. */
        Instant authTime,
        Instant expiresAt,
        boolean revoked,
        RevocationReason revokedReason
) {

    public RefreshToken {
        scope = Set.copyOf(scope);
    }

    public boolean isExpired(Instant now) {
        return now.isAfter(expiresAt);
    }
}
